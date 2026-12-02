#!/usr/bin/env python3
"""
Tests of the release tools (keygen, sign, verify) with throwaway keys in a
temporary folder. Run: python3 tools/release/test_release_tools.py
"""

import os
import stat
import struct
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import sms_sigblock as sb  # noqa: E402

SIGN = os.path.join(HERE, "sms_sign.py")
KEYGEN = os.path.join(HERE, "sms_keygen.py")


def gateway_image(desc_version=b"2.1.3", marker=b"2.1.3", chip=0, size=1024):
    img = bytearray(size)
    img[0] = sb.ESP_IMAGE_MAGIC
    struct.pack_into("<H", img, 12, chip)
    struct.pack_into("<I", img, sb.APP_DESC_OFFSET, sb.ESP_APP_DESC_MAGIC)
    img[sb.APP_DESC_OFFSET + 16:sb.APP_DESC_OFFSET + 16 + len(desc_version)] = desc_version
    for i in range(300, size):
        img[i] = (i * 7 + 3) & 0xFF
    if marker is not None:
        m = sb.VERSION_MARKER + marker + b"\0"
        img[400:400 + len(m)] = m
    return bytes(img)


RELEASE_KEYS = os.path.join(HERE, "..", "..", "src", "Security", "ReleaseKeys.h")


def key_table(*entries):
    """A ReleaseKeys.h-like header with the given slot initializers."""
    return ("namespace ReleaseKeys {\n"
            f"constexpr size_t SLOTS = {len(entries)};\n"
            "constexpr Key KEYS[SLOTS] = {\n" + "\n".join(entries) + "\n};\n}\n").encode()


def read(path):
    with open(path, "rb") as f:
        return f.read()


def run(*args, env=None):
    e = dict(os.environ)
    e.pop("SMS_SIGN_KEY", None)
    e.update(env or {})
    return subprocess.run([sys.executable] + list(args), capture_output=True, text=True, env=e)


class Tools(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name
        self.keydir = os.path.join(self.d, "keys")
        self.key = os.path.join(self.keydir, "k.pem")
        self.pub = os.path.join(self.keydir, "k.pub.pem")
        r = run(KEYGEN, self.key)
        self.assertEqual(r.returncode, 0, r.stderr)

    def tearDown(self):
        self.tmp.cleanup()

    def file(self, name, data):
        p = os.path.join(self.d, name)
        with open(p, "wb") as f:
            f.write(data)
        return p

    def sign(self, data, *extra, name="in.bin", out="out.bin", test_image=True):
        """Signs with the throwaway key, as a test image unless test_image=False."""
        src = self.file(name, data)
        dst = os.path.join(self.d, out)
        flags = ["--test-image"] if test_image else []
        return run(SIGN, "sign", "--key", self.key, *flags, *extra, src, dst), dst

    def verify(self, path, *extra):
        return run(SIGN, "verify", "--pub", self.pub, *extra, path)

    # ------------------------------------------------------------ keygen

    def test_keygen_files_and_modes(self):
        self.assertEqual(stat.S_IMODE(os.stat(self.key).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(self.keydir).st_mode), 0o700)
        self.assertTrue(os.path.exists(self.pub))
        with open(self.pub, "rb") as f:
            self.assertNotIn(b"PRIVATE", f.read())
        r = run(KEYGEN, self.key)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("refusing to overwrite", r.stderr)
        r = run(KEYGEN, "--show", self.key)
        self.assertEqual(r.returncode, 0)
        self.assertNotIn("PRIVATE", r.stdout)

    def test_keygen_prints_key_slot(self):
        r = run(KEYGEN, "--show", self.key)
        self.assertEqual(r.returncode, 0, r.stderr)
        pub = sb.load_public_key(self.pub)
        kid = sb.key_id(pub)
        self.assertIn(f"key id {kid:08x}; slot for src/Security/ReleaseKeys.h:", r.stdout)
        entry = sb.c_table_entry(pub)
        self.assertIn(entry, r.stdout)
        lines = entry.split("\n")
        self.assertEqual(lines[0], f"    // release key, key id {kid:08x}")
        self.assertEqual(lines[1], f"    {{0x{kid:08X}u,")
        self.assertEqual(lines[2], "        {")
        self.assertTrue(lines[3].startswith("         0x04, "))
        self.assertEqual([len(l.split(",")) - 1 for l in lines[3:-1]], [13] * 5)
        self.assertEqual(lines[-1], "        }},")

    def test_keygen_tightens_open_folder(self):
        folder = os.path.join(self.d, "open")
        os.mkdir(folder, 0o755)
        os.chmod(folder, 0o755)
        r = run(KEYGEN, os.path.join(folder, "x.pem"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("tightened to 700", r.stderr)
        self.assertEqual(stat.S_IMODE(os.stat(folder).st_mode), 0o700)

    def test_keygen_pub_write_failure_removes_private_key(self):
        import contextlib
        import io
        import sms_keygen as kg
        real = kg.write_new
        calls = []

        def failing(path, data, mode):
            calls.append(path)
            if path.endswith(".pub.pem"):
                raise OSError(28, "No space left on device")
            return real(path, data, mode)

        path = os.path.join(self.keydir, "f.pem")
        err = io.StringIO()
        old_argv = sys.argv
        kg.write_new = failing
        sys.argv = ["sms_keygen.py", path]
        try:
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                rc = kg.main()
        finally:
            kg.write_new = real
            sys.argv = old_argv
        self.assertEqual(rc, 1)
        self.assertEqual(len(calls), 2)
        self.assertFalse(os.path.lexists(path))
        self.assertFalse(os.path.lexists(kg.pub_path(path)))
        self.assertIn("private key was removed", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())

    def test_keygen_interrupt_removes_private_key(self):
        import contextlib
        import io
        import sms_keygen as kg
        real = kg.write_new

        def interrupted(path, data, mode):
            if path.endswith(".pub.pem"):
                raise KeyboardInterrupt()
            return real(path, data, mode)

        path = os.path.join(self.keydir, "i.pem")
        err = io.StringIO()
        old_argv = sys.argv
        kg.write_new = interrupted
        sys.argv = ["sms_keygen.py", path]
        try:
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(KeyboardInterrupt):
                    kg.main()
        finally:
            kg.write_new = real
            sys.argv = old_argv
        self.assertFalse(os.path.lexists(path))
        self.assertIn("private key was removed", err.getvalue())

    def test_keygen_mode_despite_umask(self):
        import sms_keygen as kg
        old = os.umask(0o777)
        try:
            p = os.path.join(self.keydir, "u.bin")
            kg.write_new(p, b"x", 0o600)
        finally:
            os.umask(old)
        self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o600)

    # ------------------------------------------------------------ sign

    def test_gateway_sign_verify(self):
        r, out = self.sign(gateway_image())
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("(verified)", r.stdout)
        self.assertEqual(self.verify(out).returncode, 0)
        self.assertEqual(self.verify(out, "--version", "2.1.3").returncode, 0)
        self.assertEqual(self.verify(out, "--version", "2.1.4").returncode, 1)

    def test_block_kind_and_target(self):
        r, out = self.sign(gateway_image())
        self.assertEqual(r.returncode, 0, r.stderr)
        info = sb.parse_block(read(out)[-sb.SIZE:])
        self.assertEqual(info["kind"], sb.KIND_SMS_GATEWAY)
        self.assertEqual(info["kind"], 3)
        self.assertEqual(info["target"], sb.TARGET_GATEWAY_PRO)
        self.assertEqual(info["target"], 16)
        self.assertEqual(info["version"], 0x020103)
        self.assertEqual(struct.unpack_from("<HI", read(out), len(read(out)) - sb.SIZE + 6), (3, 16))

    def test_sign_key_from_env(self):
        src = self.file("in.bin", gateway_image())
        dst = os.path.join(self.d, "env.bin")
        r = run(SIGN, "sign", "--test-image", src, dst)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("SMS_SIGN_KEY", r.stderr)
        r = run(SIGN, "sign", "--test-image", src, dst, env={"SMS_SIGN_KEY": self.key})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.verify(dst).returncode, 0)

    def test_non_esp32_image_refused(self):
        r, out = self.sign(gateway_image(chip=9))  # ESP32-S3
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("unsupported chip (id 9)", r.stderr)
        self.assertFalse(os.path.lexists(out))

    def test_version_from_marker_and_cross_check(self):
        img = gateway_image(desc_version=b"6671d0b", marker=b"2.0.0")
        r, out = self.sign(img)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("version marker", r.stdout)
        self.assertEqual(sb.parse_block(read(out)[-128:])["version"], 0x020000)
        r, _ = self.sign(img, "--version", "2.0.1", out="o2.bin")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("differs", r.stderr)
        r, _ = self.sign(img, "--version", "2.0.0", out="o3.bin")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_no_marker_refused(self):
        # neither a descriptor version nor --version stands in for the marker
        for desc in (b"6671d0b", b"2.1.3"):
            r, out = self.sign(gateway_image(desc_version=desc, marker=None), "--version", "2.1.3",
                               out=f"nm-{desc.decode()}.bin")
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("not an SMS gateway image: no SMSGW_FW_VERSION marker", r.stderr)
            self.assertFalse(os.path.lexists(out))
        r, _ = self.sign(gateway_image(desc_version=b"2.1.3"), "--version", "2.1.4")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("differs", r.stderr)

    def test_verify_no_marker_invalid(self):
        key = sb.load_private_key(self.key)
        img = gateway_image(marker=None)
        block = sb.build_block(sb.KIND_SMS_GATEWAY, sb.TARGET_GATEWAY_PRO, 0x020103, img, key)
        r = self.verify(self.file("nm.bin", img + block))
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("no SMSGW_FW_VERSION marker", r.stdout)

    def test_descriptor_and_marker_must_agree(self):
        r, _ = self.sign(gateway_image(desc_version=b"2.0.0", marker=b"2.0.1"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("differs from the image's version marker", r.stderr)
        r, out = self.sign(gateway_image(desc_version=b"2.0.0", marker=b"2.0.0"), out="same.bin")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("esp_app_desc_t", r.stdout)

    def test_two_markers_refused(self):
        img = bytearray(gateway_image(desc_version=b"x", marker=b"2.0.0"))
        m = sb.VERSION_MARKER + b"2.0.1\0"
        img[600:600 + len(m)] = m
        r, _ = self.sign(bytes(img))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("more than one", r.stderr)

    def test_prerelease_needs_force(self):
        img = gateway_image(desc_version=b"x", marker=b"2.0.0-dev")
        r, _ = self.sign(img)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("pre-release", r.stderr)
        r, _ = self.sign(img, "--force")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_key_mode_checked(self):
        os.chmod(self.key, 0o640)
        r, _ = self.sign(gateway_image())
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("chmod 600", r.stderr)

    def test_key_folder_mode_checked(self):
        os.chmod(self.keydir, 0o770)
        r, _ = self.sign(gateway_image())
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("writable by group or others", r.stderr)
        os.chmod(self.keydir, 0o700)
        r, _ = self.sign(gateway_image(), out="ok.bin")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_key_folder_of_symlink_target_checked(self):
        # A link in a private folder to a key in a private folder is fine ...
        open_dir = os.path.join(self.d, "open")
        os.mkdir(open_dir)
        os.chmod(open_dir, 0o700)
        link = os.path.join(open_dir, "k.pem")
        os.symlink(self.key, link)
        src = self.file("in.bin", gateway_image())
        r = run(SIGN, "sign", "--test-image", "--key", link, src, os.path.join(self.d, "a.bin"))
        self.assertEqual(r.returncode, 0, r.stderr)
        # ... a link in an open folder is not (anyone can point it elsewhere) ...
        os.chmod(open_dir, 0o777)
        r = run(SIGN, "sign", "--test-image", "--key", link, src, os.path.join(self.d, "a2.bin"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("writable by group or others", r.stderr)
        self.assertIn(open_dir, r.stderr)
        os.remove(link)
        # ... nor a link in the private folder to a key in an open folder
        os.chmod(open_dir, 0o700)
        real = os.path.join(open_dir, "real.pem")
        os.rename(self.key, real)
        os.symlink(real, self.key)
        os.chmod(open_dir, 0o777)
        r, _ = self.sign(gateway_image(), out="b.bin")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("writable by group or others", r.stderr)

    @unittest.skipUnless(hasattr(os, "getuid") and os.getuid() == 0, "needs root to hand the folder to another uid")
    def test_key_folder_owner_checked(self):
        os.chown(self.keydir, 65534, -1)
        try:
            r, _ = self.sign(gateway_image())
        finally:
            os.chown(self.keydir, 0, -1)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not to you", r.stderr)

    def test_output_and_stale_tmp(self):
        r, out = self.sign(gateway_image())
        self.assertEqual(r.returncode, 0)
        r, _ = self.sign(gateway_image())
        self.assertIn("exists", r.stderr)
        self.file("new.bin.tmp", b"stale")
        r, _ = self.sign(gateway_image(), out="new.bin")
        self.assertIn("stale", r.stderr)
        r, _ = self.sign(gateway_image(), "--force", out="new.bin")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.d, "new.bin.tmp")))

    def test_already_signed_refused(self):
        r, out = self.sign(gateway_image())
        r2 = run(SIGN, "sign", "--test-image", "--key", self.key, out, out + "2")
        self.assertNotEqual(r2.returncode, 0)
        self.assertIn("already signed", r2.stderr)

    # ------------------------------------------------------------ release keys

    def test_key_not_in_table_refused(self):
        pub = sb.load_public_key(self.pub)
        self.assertNotIn(sb.key_id(pub), sb.release_key_table(RELEASE_KEYS))
        r, out = self.sign(gateway_image(), test_image=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(f"key id {sb.key_id(pub):08x} is not in the release key table", r.stderr)
        self.assertIn("--test-image", r.stderr)
        self.assertFalse(os.path.lexists(out))
        r, out = self.sign(gateway_image(), out="t.bin")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_table_key_signs_release_but_not_test_image(self):
        pub = sb.load_public_key(self.pub)
        for i, slots in enumerate(((sb.c_table_entry(pub), "    {0, {}},"),
                                   ("    {0, {}},", sb.c_table_entry(pub, "next key")))):
            table = self.file(f"rk{i}.h", key_table(*slots))
            r, out = self.sign(gateway_image(), "--release-keys", table, out=f"t{i}.bin")
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("--test-image with a release key", r.stderr)
            self.assertFalse(os.path.lexists(out))
            r, out = self.sign(gateway_image(), "--release-keys", table, out=f"p{i}.bin",
                               test_image=False)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(self.verify(out).returncode, 0)

    def test_bad_table_refuses(self):
        pub = sb.load_public_key(self.pub)
        wrong = sb.c_table_entry(pub).replace(f"0x{sb.key_id(pub):08X}u", "0x12345678u")
        cases = ((None, "cannot read the release key table"),
                 (b"// no table\n", "no SLOTS count"),
                 (key_table("    {0x12345678u, {0x04, 0x01}},"), "65-byte point"),
                 (key_table(wrong), "does not match its point"),
                 (b"\xff\xfe", "not a UTF-8 text file"))
        for i, (content, why) in enumerate(cases):
            path = os.path.join(self.d, "missing.h") if content is None else self.file(f"bad{i}.h", content)
            for test_image in (True, False):
                r, out = self.sign(gateway_image(), "--release-keys", path, out=f"bad{i}{test_image}.bin",
                                   test_image=test_image)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(path, r.stderr)
                self.assertIn(why, r.stderr)
                self.assertNotIn("Traceback", r.stderr)
                self.assertFalse(os.path.lexists(out))

    def test_foreign_release_key_id_refused(self):
        import sms_sign as ss
        self.assertEqual(sb.FOREIGN_RELEASE_KEY_ID, 0x76091636)
        pub = sb.load_public_key(self.pub)
        point = sb.public_point(pub)
        # whatever the flags and the table (even one that lists it)
        table = self.file("rk.h", key_table(sb.c_table_entry(pub)))
        for path in (RELEASE_KEYS, table, os.path.join(self.d, "missing.h")):
            for test_image in (True, False):
                why = ss.signing_key_problem(0x76091636, point, path, test_image)
                self.assertIsNotNone(why)
                self.assertIn("76091636 is the expLORA release key", why)
        self.assertIsNone(ss.signing_key_problem(sb.key_id(pub), point, table, False))
        self.assertIsNone(ss.signing_key_problem(sb.key_id(pub), point, RELEASE_KEYS, True))
        # the same refusal through the CLI, with the key id stubbed
        import contextlib
        import io
        src = self.file("in.bin", gateway_image())
        real_key_id = ss.sb.key_id
        old_argv = sys.argv
        err = io.StringIO()
        ss.sb.key_id = lambda k: 0x76091636
        sys.argv = ["sms_sign.py", "sign", "--key", self.key, "--test-image", src,
                    os.path.join(self.d, "x.bin")]
        try:
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit) as cm:
                    ss.main()
        finally:
            ss.sb.key_id = real_key_id
            sys.argv = old_argv
        self.assertEqual(cm.exception.code, 1)
        self.assertIn("76091636 is the expLORA release key", err.getvalue())
        self.assertFalse(os.path.lexists(os.path.join(self.d, "x.bin")))

    def test_verify_warns_on_foreign_release_key_id(self):
        key = sb.load_private_key(self.key)
        img = gateway_image()
        block = sb.build_block(sb.KIND_SMS_GATEWAY, sb.TARGET_GATEWAY_PRO, 0x020103, img, key,
                               claimed_key_id=0x76091636)
        r = self.verify(self.file("f.bin", img + block))
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("warning: key id 76091636 is the expLORA release key", r.stdout)
        r, out = self.sign(img)
        self.assertNotIn("warning", self.verify(out).stdout)

    def test_release_key_table_strict(self):
        pub = sb.load_public_key(self.pub)
        kid = sb.key_id(pub)
        real = read(RELEASE_KEYS).decode()
        real_table = sb.release_key_table(RELEASE_KEYS)
        self.assertEqual(len(real_table), 1)  # slot 1 ({0, {}}) is skipped
        self.assertNotIn(sb.FOREIGN_RELEASE_KEY_ID, real_table)
        (real_id, real_point), = real_table.items()
        real_literal = f"{{0x{real_id:08X}u,"
        self.assertIn(real_literal, real)
        entry = sb.c_table_entry(pub)
        literal = f"{{0x{kid:08X}u,"
        # the real header with the throwaway key in the release slot
        start = real.index("    // release key, key id")
        end = real.index("    {0, {}},")
        mine = real[:start] + entry + "\n" + real[end:]
        path = self.file("mine.h", mine.encode())
        self.assertEqual(set(sb.release_key_table(path)), {kid})
        r, out = self.sign(gateway_image(), "--release-keys", path, out="mine.bin")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--test-image with a release key", r.stderr)
        # the same slot in another literal form must not be skipped: the table is refused
        for i, form in enumerate((f"{{0x{kid:08X}U,", f"{{{kid},", f"{{UINT32_C(0x{kid:08X}),")):
            path = self.file(f"form{i}.h", mine.replace(literal, form).encode())
            with self.assertRaises(sb.FormatError):
                sb.release_key_table(path)
            r, out = self.sign(gateway_image(), "--release-keys", path, out=f"form{i}.bin")
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("KEYS slots parsed", r.stderr)
            self.assertNotIn("Traceback", r.stderr)
            self.assertFalse(os.path.lexists(out))
        # slot count mismatch: the KEYS body ends at its own "};", so a skipped
        # slot plus a later array's empty slot do not add up to SLOTS
        later = (real.replace(real_literal, real_literal.replace("u,", "U,"))
                 + "constexpr Key OTHER[1] = {\n    {0, {}},\n};\n")
        decl = real.index("constexpr Key KEYS")
        close = real.index("};", decl) + 2
        ifdef = (real[:decl] + "#ifdef BENCH_ONLY\nconstexpr Key KEYS[SLOTS] = {{0, {}}, {0, {}}};\n#else\n"
                 + real[decl:close] + "\n#endif" + real[close:])
        slots2 = real.replace("namespace", "namespace A {\nconstexpr size_t SLOTS = 2;\n}\nnamespace", 1)
        keys2 = real[:close] + "\nconstexpr Key KEYS[1] = {\n    {0, {}},\n};" + real[close:]
        three = real.replace("constexpr size_t SLOTS = 2;", "constexpr size_t SLOTS = 3;")
        for name, text, why in (("later.h", later, "KEYS slots parsed"),
                                ("three.h", three, "2 of 3 KEYS slots parsed"),
                                ("ifdef.h", ifdef, "preprocessor conditional"),
                                ("slots2.h", slots2, "more than one SLOTS declaration"),
                                ("keys2.h", keys2, "more than one KEYS table")):
            path = self.file(name, text.encode())
            with self.assertRaises(sb.FormatError):
                sb.release_key_table(path)
            for test_image in (True, False):
                r, out = self.sign(gateway_image(), "--release-keys", path, out=f"{name}{test_image}.bin",
                                   test_image=test_image)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(why, r.stderr)
                self.assertNotIn("Traceback", r.stderr)
                self.assertFalse(os.path.lexists(out))
        # a // inside a block comment does not hide the table (and the key is still found)
        decl = mine.index("constexpr Key KEYS")
        close = mine.index("};", decl) + 2
        commented = (mine[:decl] + "/* see http://example.com/keys */\n" + mine[decl:close]
                     + "\n/* end of table */" + mine[close:])
        path = self.file("comment.h", commented.encode())
        self.assertIn(kid, sb.release_key_table(path))
        # point/key id mismatch: the release key id over another point
        swapped = mine.replace(literal, real_literal)
        path = self.file("swapped.h", swapped.encode())
        with self.assertRaises(sb.FormatError) as cm:
            sb.release_key_table(path)
        self.assertIn("does not match its point", str(cm.exception))

    # ------------------------------------------------------------ verify

    def test_verify_needs_public_key(self):
        r, out = self.sign(gateway_image())
        self.assertNotEqual(run(SIGN, "verify", out).returncode, 0)  # --pub is required
        r = run(SIGN, "verify", "--pub", self.key, out)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("private key", r.stderr)

    def test_verify_unsigned(self):
        self.assertEqual(self.verify(self.file("u.bin", gateway_image())).returncode, 2)

    def test_verify_tampered(self):
        r, out = self.sign(gateway_image())
        good = read(out)
        n = len(good) - 128
        cases = {"payload": 700, "kind": n + 6, "target": n + 8, "version": n + 12, "length": n + 16,
                 "key id": n + 20, "hash": n + 30, "r": n + 60, "s": n + 100, "reserved": n + 125}
        for name, off in cases.items():
            bad = bytearray(good)
            bad[off] ^= 0x01
            r = self.verify(self.file("t.bin", bytes(bad)))
            self.assertEqual(r.returncode, 1, f"{name}: {r.stdout}")
        # Another key
        other = os.path.join(self.d, "other", "o.pem")
        run(KEYGEN, other)
        r = run(SIGN, "verify", "--pub", other[:-4] + ".pub.pem", out)
        self.assertEqual(r.returncode, 1)
        self.assertIn("not among the given keys", r.stdout)
        # Truncated by one byte: no block at the end any more
        self.assertEqual(self.verify(self.file("c.bin", good[:-1])).returncode, 2)

    def test_verify_foreign_kind_invalid(self):
        """A validly signed block of kind 1 (expLORA gateway image) is refused."""
        key = sb.load_private_key(self.key)
        img = gateway_image()
        block = sb.build_block(1, 1, sb.parse_version("2.1.3"), img, key)
        self.assertEqual(sb.parse_block(block)["kind"], 1)
        r = self.verify(self.file("foreign.bin", img + block))
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("not an SMS gateway image (kind 1: expLORA gateway)", r.stdout)
        # Kind 1 with this board's target: still another product's image
        block = sb.build_block(1, sb.TARGET_GATEWAY_PRO, sb.parse_version("2.1.3"), img, key)
        r = self.verify(self.file("foreign2.bin", img + block))
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("not an SMS gateway image", r.stdout)
        # Kind 3 for another target
        block = sb.build_block(sb.KIND_SMS_GATEWAY, 1, sb.parse_version("2.1.3"), img, key)
        r = self.verify(self.file("target.bin", img + block))
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("block target 1", r.stdout)

    def test_parse_block_kinds(self):
        key = sb.load_private_key(self.key)
        img = gateway_image()
        for kind in (1, 2, 3):
            self.assertEqual(sb.parse_block(sb.build_block(kind, 16, 0x020103, img, key))["kind"], kind)
        for kind in (0, 4):
            with self.assertRaises(sb.FormatError):
                sb.parse_block(sb.build_block(kind, 16, 0x020103, img, key))
            r = self.verify(self.file(f"k{kind}.bin", img + sb.build_block(kind, 16, 0x020103, img, key)))
            self.assertEqual(r.returncode, 1)
            self.assertIn(f"unknown kind {kind}", r.stdout)

    def test_key_id_zero_is_malformed(self):
        key = sb.load_private_key(self.key)
        img = gateway_image()
        block = sb.build_block(sb.KIND_SMS_GATEWAY, sb.TARGET_GATEWAY_PRO, 0x020103, img, key, claimed_key_id=0)
        with self.assertRaises(sb.FormatError):
            sb.parse_block(block)
        good = sb.build_block(sb.KIND_SMS_GATEWAY, sb.TARGET_GATEWAY_PRO, 0x020103, img, key)
        self.assertEqual(sb.parse_block(good)["key_id"], sb.key_id(key.public_key()))

    def test_parse_version_ascii_only(self):
        self.assertEqual(sb.parse_version("2.0.0-dev"), 0x020000)
        for bad in ["１.2.3", "1.2.3\n", "١.2.3"]:
            with self.assertRaises(sb.FormatError):
                sb.parse_version(bad)


if __name__ == "__main__":
    unittest.main()
