#!/usr/bin/env python3
"""Compare signapple's executable segment fields with Apple's codesign.

Usage: execseg_test.py CHECKOUT WORKDIR [--baseline CHECKOUT] [--extra FILE...]

Builds small Mach-O files and an app bundle with clang and adds any --extra
files. Each one is signed three ways, always on a copy:
  apple      Apple's codesign, ad hoc
  signapple  the signapple CHECKOUT, in place
  detached   the signapple CHECKOUT, sign --detach then apply (the release flow)
The signapple runs use a throwaway self-signed certificate, so their output
does not launch: macOS kills code signed by an unknown certificate chain. For
every architecture slice the script compares execSegBase, execSegLimit and
execSegFlags, and asks codesign whether the signapple output is valid on disk.
With --baseline it also checks that both checkouts produce the same
CodeDirectory apart from those three fields.

Run it on macOS with the Python of an environment that has signapple's
dependencies. WORKDIR must not exist yet. Signing asks Apple's timestamp
server for a timestamp, as signapple always does.
"""
import argparse
import os
import plistlib
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cdinfo

SOURCE = "int answer(void) { return 42; }\nint main(void) { return answer() - 42; }\n"
PASSPHRASE = "test"
SUBJECT = "/CN=signapple exec seg test/OU=TESTTEAM01/O=Test"
# Loads signapple from the checkout given as first argument and refuses any other copy.
RUNNER = (
    "import os, sys; checkout = os.path.realpath(sys.argv[1]); sys.path.insert(0, checkout);"
    " sys.argv = ['signapple'] + sys.argv[2:]; import signapple;"
    " loaded = os.path.realpath(signapple.__file__);"
    " assert loaded.startswith(checkout + os.sep), f'signapple loaded from {loaded}';"
    " signapple.main()"
)
BUILDS = {
    "hello_arm64": ["-arch", "arm64"],
    "hello_x86_64": ["-arch", "x86_64"],
    "libfoo_arm64.dylib": ["-arch", "arm64", "-dynamiclib"],
    "foo_arm64.bundle": ["-arch", "arm64", "-bundle"],
}
UNIVERSAL = ("hello_universal", ["hello_x86_64", "hello_arm64"])
APP = "Hello.app"
# The bundle's main executable is the only binary signapple signs in a bundle.
APP_BINARY = os.path.join(APP, "Contents", "MacOS", "Hello")
INFO_PLIST = {"CFBundleExecutable": "Hello", "CFBundleIdentifier": "org.example.hello"}


def run(*cmd):
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        sys.exit(f"command failed: {' '.join(cmd)}\n{result.stdout}{result.stderr}")
    return result.stdout


def build_inputs(directory, extra):
    os.makedirs(directory)
    source = os.path.join(directory, "hello.c")
    with open(source, "w") as f:
        f.write(SOURCE)
    for name, flags in BUILDS.items():
        run("clang", *flags, "-o", os.path.join(directory, name), source)
    name, parts = UNIVERSAL
    run(
        "lipo",
        "-create",
        *(os.path.join(directory, p) for p in parts),
        "-output",
        os.path.join(directory, name),
    )
    contents = os.path.join(directory, APP, "Contents")
    for subdir in ("MacOS", "Resources"):
        os.makedirs(os.path.join(contents, subdir))
    shutil.copy(
        os.path.join(directory, "hello_arm64"), os.path.join(directory, APP_BINARY)
    )
    with open(os.path.join(contents, "Info.plist"), "wb") as f:
        plistlib.dump(INFO_PLIST, f)
    with open(os.path.join(contents, "Resources", "readme.txt"), "w") as f:
        f.write("resource\n")
    extra_names = [os.path.basename(shutil.copy(path, directory)) for path in extra]
    return [*BUILDS, name, APP, *extra_names]


def make_p12(directory):
    os.makedirs(directory)
    key, cert, p12 = (
        os.path.join(directory, n) for n in ("key.pem", "cert.pem", "test.p12")
    )
    run(
        "/usr/bin/openssl",
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "2",
        "-subj",
        SUBJECT,
        "-addext",
        "keyUsage=critical,digitalSignature",
        "-addext",
        "extendedKeyUsage=critical,codeSigning",
        "-keyout",
        key,
        "-out",
        cert,
    )
    run(
        "/usr/bin/openssl",
        "pkcs12",
        "-export",
        "-inkey",
        key,
        "-in",
        cert,
        "-out",
        p12,
        "-passout",
        f"pass:{PASSPHRASE}",
    )
    return p12


def sign_copies(names, src_dir, dst_dir, sign):
    os.makedirs(dst_dir)
    for name in names:
        source, target = os.path.join(src_dir, name), os.path.join(dst_dir, name)
        (shutil.copytree if os.path.isdir(source) else shutil.copy)(source, target)
        sign(target)


def slice_infos(path):
    with open(path, "rb") as f:
        return [cdinfo.parse(macho) for macho in cdinfo.slices(f.read())]


def valid_on_disk(path):
    # The self-signed certificate fails the designated requirement, so only this line counts.
    result = subprocess.run(
        [
            "codesign",
            "--verify",
            "--strict",
            "--all-architectures",
            "--verbose=2",
            path,
        ],
        capture_output=True,
        text=True,
    )
    return "valid on disk" in result.stderr


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("checkout", type=os.path.abspath)
    parser.add_argument("workdir", type=os.path.abspath)
    parser.add_argument("--baseline", type=os.path.abspath)
    parser.add_argument("--extra", nargs="*", default=[])
    args = parser.parse_args()
    trees = ["apple", "signapple", "detached"] + (["baseline"] if args.baseline else [])
    dirs = {n: os.path.join(args.workdir, n) for n in ["in", "cert", "sigs", *trees]}
    names = build_inputs(dirs["in"], args.extra)
    p12 = make_p12(dirs["cert"])

    def signapple(checkout, *cmd):
        return run(sys.executable, "-I", "-c", RUNNER, checkout, *cmd)

    def sign_args(*options):
        return [
            "sign",
            "-f",
            "--hardened-runtime",
            *options,
            "--passphrase",
            PASSPHRASE,
            p12,
        ]

    def sign_detached(target):
        name = os.path.basename(target)
        sig_dir = os.path.join(dirs["sigs"], name)
        signapple(args.checkout, *sign_args("--detach", sig_dir), target)
        # A bundle's signature is one directory. A binary has one file per architecture.
        sigs = [name] if os.path.isdir(target) else sorted(os.listdir(sig_dir))
        for sig in sigs:
            sig_path = os.path.join(sig_dir, sig)
            # apply reports failure only in its output.
            out = signapple(args.checkout, "apply", "--no-verify", target, sig_path)
            if "Code signature applied" not in out:
                sys.exit(f"apply failed for {target}: {out}")

    signers = {
        "apple": lambda target: run(
            "codesign",
            "--force",
            "--sign",
            "-",
            "--options",
            "runtime",
            "--timestamp=none",
            target,
        ),
        "signapple": lambda target: signapple(
            args.checkout, *sign_args("--no-verify"), target
        ),
        "detached": sign_detached,
        "baseline": lambda target: signapple(
            args.baseline, *sign_args("--no-verify"), target
        ),
    }
    for tree in trees:
        sign_copies(names, dirs["in"], dirs[tree], signers[tree])

    failures = 0
    for name in names:
        binary = APP_BINARY if name == APP else name
        signed = {tree: slice_infos(os.path.join(dirs[tree], binary)) for tree in trees}
        verified = all(
            valid_on_disk(os.path.join(dirs[t], name))
            for t in ("signapple", "detached")
        )
        for index, apple in enumerate(signed["apple"]):
            ours, detached = signed["signapple"][index], signed["detached"][index]
            # Apple's rule: __TEXT file range, main binary flag only for executables.
            rule = (*apple["text"], 1 if apple["filetype"] == cdinfo.MH_EXECUTE else 0)
            checks = {
                "codesign follows rule": cdinfo.exec_seg(apple["cd"]) == rule,
                "signapple equals codesign": cdinfo.exec_seg(ours["cd"]) == rule,
                "detached equals codesign": cdinfo.exec_seg(detached["cd"]) == rule,
                "codesign finds signapple output valid on disk": verified,
            }
            if args.baseline:
                old, fields = signed["baseline"][index]["cd"], cdinfo.EXEC_SEG_FIELDS
                checks["only exec seg fields differ from baseline"] = all(
                    cd[: fields.start] == old[: fields.start]
                    and cd[fields.stop :] == old[fields.stop :]
                    for cd in (ours["cd"], detached["cd"])
                )
            failed = [label for label, ok in checks.items() if not ok]
            failures += len(failed)
            print(
                f"{name} {apple['cpu']} {cdinfo.FILETYPES[apple['filetype']]}: "
                f"codesign={cdinfo.exec_seg(apple['cd'])} signapple={cdinfo.exec_seg(ours['cd'])} "
                f"detached={cdinfo.exec_seg(detached['cd'])} "
                + ("PASS" if not failed else "FAIL: " + ", ".join(failed))
            )
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
