"""
Pins what the framework library build (pioarduino hybrid compile,
custom_sdkconfig in platformio.ini) would otherwise take at build time:

- the platform's own Python environment (<core>/penv) installs
  `pioarduino>=6.2.0` from PyPI; 6.2.0.post1 is rejected by the platform's
  version check ("6.2.0-post.1" < 6.2.0) and the nested `pio run` of the
  hybrid compile then removes the platform and fails. The environment is
  set to exactly PIOARDUINO here, before the library build starts;
- the ESP-IDF managed components: the library build resolves Arduino's
  idf_component.yml ranges (e.g. joltwallet/littlefs ^1.22.1) against the
  registry at build time. scripts/idf/dependencies.lock is copied to the
  project directory before the build: its manifest_hash is this
  project's, so the component manager takes its exact versions without
  solving (littlefs 1.22.3 as in the prebuilt 3.3.12 libraries, which
  check_wraps.py verifies; the other components as resolved on
  2026-11-25 - of them the firmware links only lan867x and
  network_provisioning, at the prebuilt libraries' versions). A framework
  or platform update changes the manifest: then build once, take the
  dependencies.lock the build writes (it is deleted after the library
  build - copy it while it runs) and review its versions.

The core directory itself is the project's own (platformio.ini core_dir):
the hybrid compile rewrites the framework library package of its core.

Reproducible images: SOURCE_DATE_EPOCH (the time of the checked-out
commit; outside git it must be set) for every compiler run, so __DATE__ /
__TIME__ (the Arduino core's chip report) are the same in every build of
a commit; the application descriptor carries no build time
(CONFIG_APP_COMPILE_TIME_DATE=n) and a fixed project name (CMakeLists.txt
of the library build); no absolute path in the debug information
(-ffile-prefix-map here, CONFIG_APP_REPRODUCIBLE_BUILD in the library
build), so a checkout in any directory builds the same image.
"""

import filecmp
import os
import shutil
import subprocess

Import("env")  # noqa: F821

PIOARDUINO = "6.2.0"

project = env.subst("$PROJECT_DIR")  # noqa: F821
core = env.subst("$PROJECT_CORE_DIR")  # noqa: F821


def pin_penv():
    penv = os.path.join(core, "penv")
    py = os.path.join(penv, "bin", "python")
    uv = os.path.join(penv, "bin", "uv")
    if not os.path.isfile(py):
        print("pin_build.py: no %s yet (the platform creates it) - nothing to pin" % penv)
        return
    r = subprocess.run([py, "-c", "import importlib.metadata as m; print(m.version('pioarduino'))"],
                       capture_output=True, text=True)
    have = r.stdout.strip()
    if have == PIOARDUINO:
        return
    print("pin_build.py: %s/penv has pioarduino %s - installing %s" % (os.path.basename(core), have or "?",
                                                                       PIOARDUINO))
    cmd = ([uv, "pip", "install", "--python=" + py] if os.path.isfile(uv) else [py, "-m", "pip", "install"])
    subprocess.run(cmd + ["pioarduino==" + PIOARDUINO], check=True)


def pin_components():
    src = os.path.join(project, "scripts", "idf", "dependencies.lock")
    dst = os.path.join(project, "dependencies.lock")
    if not os.path.isfile(dst) or not filecmp.cmp(src, dst, shallow=False):
        shutil.copyfile(src, dst)
        print("pin_build.py: IDF component versions from scripts/idf/dependencies.lock")


def source_date_epoch():
    t = os.environ.get("SOURCE_DATE_EPOCH", "")
    if not t.isdigit():
        try:
            t = subprocess.run(["git", "-C", project, "log", "-1", "--format=%ct"], capture_output=True, text=True,
                               timeout=30).stdout.strip()
        except OSError:
            t = ""
    if not t.isdigit():
        # a build outside a git checkout (an archived tree): it must say which
        # time it means, else two builds of the same sources would differ
        print("pin_build.py: ERROR - not a git checkout: set SOURCE_DATE_EPOCH to the release commit's time "
              "(git log -1 --format=%ct), see README 'Building'")
        env.Exit(1)  # noqa: F821
    os.environ["SOURCE_DATE_EPOCH"] = t  # the nested library build inherits it
    env["ENV"]["SOURCE_DATE_EPOCH"] = t  # noqa: F821


# The project name of the library build (pioarduino writes CMakeLists.txt
# with the directory's name, which ends up in the application descriptor of
# every image): fixed, so a clone in another directory builds the same image
PROJECT_CMAKE = """cmake_minimum_required(VERSION 3.16.0)
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(sms-gateway-pro)
"""


def pin_project_name():
    dst = os.path.join(project, "CMakeLists.txt")
    if not os.path.isfile(dst) or open(dst).read() != PROJECT_CMAKE:
        with open(dst, "w") as f:
            f.write(PROJECT_CMAKE)


def prefix_maps():
    # No absolute path of the checkout (the core is inside it) in the debug
    # information, the ELF hashed into the image: the same image in any path
    # (the library build maps its own with CONFIG_APP_REPRODUCIBLE_BUILD)
    if "=" in project:
        # GCC splits the option at the first '=': a path with one cannot be mapped
        print("pin_build.py: ERROR - the project path contains '=' (%s): -ffile-prefix-map cannot map it and "
              "the image would depend on the path; build in a directory without '='" % project)
        env.Exit(1)  # noqa: F821
    flag = "-ffile-prefix-map=%s=." % project
    env.Append(CCFLAGS=[flag], ASFLAGS=[flag])  # noqa: F821


if env.GetProjectOption("custom_sdkconfig", ""):  # noqa: F821
    pin_penv()
    pin_components()
    pin_project_name()
    source_date_epoch()
    prefix_maps()
