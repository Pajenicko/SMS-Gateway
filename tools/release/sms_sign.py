#!/usr/bin/env python3
"""
Sign or verify an SMS gateway firmware image.

  sms_sign.py sign [--key PEM] [--version X.Y.Z] [--force] [--test-image]
                   [--release-keys PATH] in.bin out.bin
  sms_sign.py verify --pub PUBLIC.pem [--pub ...] [--version X.Y.Z] file.bin

sign appends the 128-byte signature block (sms_sigblock.py), kind 3 (SMS
gateway), target 16 (Gateway Pro). The image must be an ESP32 app image of
this firmware: it must carry the SMSGW_FW_VERSION marker, whose version is
signed; when esp_app_desc_t.version is maj.min.pat too, both must agree.
--version is only a cross-check against that. A pre-release version
("2.0.0-dev") is refused unless --force.

The signing key must be a release key of src/Security/ReleaseKeys.h (the
table is parsed strictly; --release-keys names another copy). --test-image
signs a bench or test build instead, and then the key must NOT be in that
table. An unreadable or unparsable table refuses either way. Key id
76091636 (the expLORA release key) is always refused.

The private key: --key PATH, else the SMS_SIGN_KEY environment variable (a
path). It must not be readable by group or others. Keys are never printed,
only their key id. The written file is verified again with the public key
before the tool reports success.

verify checks the block against the file (kind, target, version, length,
SHA-256) and the signature with the given public key(s) (PEM public keys,
e.g. the .pub.pem written by sms_keygen.py). A block of another product
(kinds 1 and 2, expLORA images) is invalid; a block naming key id 76091636
(the expLORA release key) gets a warning line. Exit status: 0 signed and
valid, 1 invalid, 2 unsigned.
"""

import argparse
import hashlib
import os
import stat
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sms_sigblock as sb  # noqa: E402

BOARD_NAME = {sb.TARGET_GATEWAY_PRO: "Gateway Pro"}
RELEASE_KEYS = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..",
                                             "src", "Security", "ReleaseKeys.h"))


def die(msg, code=1):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(code)


def key_path(arg):
    path = arg or os.environ.get("SMS_SIGN_KEY")
    if not path:
        die("no key: pass --key or set SMS_SIGN_KEY")
    return os.path.expanduser(path)


def check_key_mode(path):
    mode = os.stat(path).st_mode
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        die(f"{path} is accessible by group or others (mode {stat.S_IMODE(mode):03o}) - chmod 600 it")
    # Both the folder the path names and the folder of the real file: a
    # symlink's own folder decides who can swap the link, the real folder
    # who can replace the key; both owned by the user who signs
    folders = [os.path.dirname(os.path.abspath(path)), os.path.dirname(os.path.realpath(path))]
    for folder in dict.fromkeys(folders):
        fst = os.stat(folder)
        fmode = fst.st_mode
        if hasattr(os, "getuid") and fst.st_uid != os.getuid():
            die(f"the key folder {folder} belongs to uid {fst.st_uid}, not to you (uid {os.getuid()}) "
                "- keep the key in your own folder")
        if fmode & (stat.S_IWGRP | stat.S_IWOTH):
            die(f"the key folder {folder} is writable by group or others (mode {stat.S_IMODE(fmode):03o}) "
                "- the key could be replaced; chmod 700 it")


def signing_key_problem(kid, point, table_path, test_image):
    """Why the key (key id, 65-byte point) must not sign, or None.

    Key id 76091636 is refused whatever the flags. Without test_image the
    key must be in the release key table, with it the key must not be
    (matched by key id or by point). An unreadable or unparsable table
    refuses."""
    if kid == sb.FOREIGN_RELEASE_KEY_ID:
        return (f"key id {kid:08x} is the expLORA release key - it never signs "
                "SMS gateway firmware")
    try:
        table = sb.release_key_table(table_path)
    except OSError as e:
        return (f"cannot read the release key table {table_path} ({e.strerror}) - "
                "pass --release-keys PATH (src/Security/ReleaseKeys.h)")
    except sb.FormatError as e:
        return f"release key table: {e}"
    listed = kid in table or point in table.values()
    if test_image and listed:
        return (f"--test-image with a release key (key id {kid:08x}, in {table_path}) - "
                "test images are signed with bench keys only")
    if not test_image and not listed:
        return (f"key id {kid:08x} is not in the release key table {table_path} - "
                "sign bench/test builds with --test-image")
    return None


def foreign_key_warning(kid):
    if kid == sb.FOREIGN_RELEASE_KEY_ID:
        return (f"warning: key id {kid:08x} is the expLORA release key - "
                "this is not a release of this firmware")
    return None


def describe(kind, target, version):
    if kind == sb.KIND_SMS_GATEWAY:
        return f"SMS gateway {BOARD_NAME.get(target, f'target {target}')} {sb.version_text(version)}"
    return f"kind {kind} ({sb.FOREIGN_KINDS.get(kind, 'unknown')}) target {target} {sb.version_text(version)}"


def check_file(info, payload, public_keys, version_override=None):
    """Problems (list of text) of a parsed block against its payload."""
    problems = []
    if info["kind"] != sb.KIND_SMS_GATEWAY:
        problems.append(f"not an SMS gateway image (kind {info['kind']}: "
                        f"{sb.FOREIGN_KINDS.get(info['kind'], 'unknown')})")
    if info["length"] != len(payload):
        problems.append(f"payload length {len(payload)} B, block says {info['length']} B")
    if hashlib.sha256(payload).digest() != info["sha256"]:
        problems.append("payload SHA-256 differs from the block")
    try:
        target, version, text, source = sb.gateway_image_info(payload, version_override)
        if target != info["target"]:
            problems.append(f"block target {info['target']}, image target {target}")
        if version != info["version"]:
            problems.append(f"block version {sb.version_text(info['version'])}, "
                            f"image version {sb.version_text(version)}")
    except sb.FormatError as e:
        problems.append(f"payload: {e}")
    kid = info["key_id"]
    if kid not in public_keys:
        problems.append(f"key id {kid:08x} is not among the given keys")
    elif not sb.signature_ok(info, public_keys[kid]):
        problems.append("signature does not verify")
    return problems


def write_exclusive(path, data, force):
    if os.path.lexists(path):
        if not force:
            die(f"{path} exists (use --force to replace it)")
    tmp = path + ".tmp"
    if os.path.lexists(tmp):
        if not force:
            die(f"{tmp} exists (a stale temporary file? use --force to remove it)")
        os.remove(tmp)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o644)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def cmd_sign(a):
    with open(a.input, "rb") as f:
        data = f.read()
    try:
        target, version, text, source = sb.gateway_image_info(data, a.version)
        print(f"version {text} from the image's {source}")
        if sb.is_prerelease(text) and not a.force:
            die(f"version {text!r} is a pre-release (it would sign as {sb.version_text(version)}) - "
                "use --force to sign it anyway")
        path = key_path(a.key)
        check_key_mode(path)
        key = sb.load_private_key(path)
    except sb.FormatError as e:
        die(str(e))
    problem = signing_key_problem(sb.key_id(key.public_key()), sb.public_point(key.public_key()),
                                  a.release_keys, a.test_image)
    if problem:
        die(problem)
    block = sb.build_block(sb.KIND_SMS_GATEWAY, target, version, data, key)
    pub = key.public_key()
    write_exclusive(a.output, data + block, a.force)
    # Read back and verify what was written
    with open(a.output, "rb") as f:
        written = f.read()
    info = sb.parse_block(written[-sb.SIZE:])
    problems = check_file(info, written[:-sb.SIZE], {sb.key_id(pub): pub}, a.version)
    if written[:-sb.SIZE] != data or problems:
        os.remove(a.output)
        die("the written file does not verify (" + "; ".join(problems or ["payload differs"]) + ") - removed")
    print(f"signed {describe(sb.KIND_SMS_GATEWAY, target, version)}: {len(data)} B payload, "
          f"key id {sb.key_id(pub):08x} -> {a.output} (verified)")


def cmd_verify(a):
    with open(a.file, "rb") as f:
        data = f.read()
    if len(data) < sb.SIZE or data[-sb.SIZE:-sb.SIZE + 4] != sb.MAGIC:
        print("unsigned (no signature block)")
        return 2
    try:
        info = sb.parse_block(data[-sb.SIZE:])
    except sb.FormatError as e:
        print(f"invalid: {e}")
        return 1
    keys = {}
    for p in a.pub:
        try:
            k = sb.load_public_key(os.path.expanduser(p))
        except (sb.FormatError, OSError) as e:
            die(str(e))
        keys[sb.key_id(k)] = k
    print(f"block: {describe(info['kind'], info['target'], info['version'])}, "
          f"{info['length']} B payload, key id {info['key_id']:08x}")
    warning = foreign_key_warning(info["key_id"])
    if warning:
        print(warning)
    problems = check_file(info, data[:-sb.SIZE], keys, a.version)
    if problems:
        for p in problems:
            print(f"invalid: {p}")
        return 1
    print("valid signature")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sign", help="append a signature block")
    s.add_argument("--key", help="private key PEM (default: $SMS_SIGN_KEY)")
    s.add_argument("--version", help="expected version (checked against the image)")
    s.add_argument("--force", action="store_true",
                   help="replace an existing output / stale .tmp, sign a pre-release version")
    s.add_argument("--test-image", action="store_true",
                   help="sign a bench/test build: the key must NOT be in the release key table")
    s.add_argument("--release-keys", default=RELEASE_KEYS,
                   help="the release key table (default: this repository's src/Security/ReleaseKeys.h)")
    s.add_argument("input")
    s.add_argument("output")
    v = sub.add_parser("verify", help="check a signed file")
    v.add_argument("--pub", action="append", required=True, help="public key PEM, repeatable")
    v.add_argument("--version", help="expected version (checked against the image)")
    v.add_argument("file")
    a = ap.parse_args()
    if a.cmd == "sign":
        cmd_sign(a)
        return 0
    return cmd_verify(a)


if __name__ == "__main__":
    sys.exit(main())
