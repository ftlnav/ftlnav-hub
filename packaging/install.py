#!/usr/bin/env python3
"""Install one verified FTL Nav Linux archive without changing instance state."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import sys
import tarfile
import tempfile
import urllib.request
import urllib.parse
import urllib.error


PRODUCT = "ftlnav-hub"
MAX_ARCHIVE = 128 * 1024 * 1024
MAX_MEMBER = 64 * 1024 * 1024
SHA = re.compile(r"[0-9a-f]{64}\Z")

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, new_url):
        fail("release source redirected")


def fail(message):
    raise ValueError(message)


def download(url, destination):
    source = urllib.parse.urlsplit(url)
    if source.scheme != "https" or not source.hostname or source.username or source.password:
        fail("release feed and archive URLs must use HTTPS")
    opener = urllib.request.build_opener(NoRedirect())
    with opener.open(url, timeout=25) as response, destination.open("xb") as output:
        remaining = MAX_ARCHIVE + 1
        while remaining:
            chunk = response.read(min(1024 * 1024, remaining))
            if not chunk:
                break
            output.write(chunk)
            remaining -= len(chunk)
    if destination.stat().st_size > MAX_ARCHIVE:
        fail("download exceeds size limit")


def copy_archive(source, folder):
    if not source.name.endswith(".tar.gz"):
        fail("expected a .tar.gz archive")
    target = Path(folder) / source.name
    descriptor = os.open(source, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        details = os.fstat(descriptor)
        if not stat.S_ISREG(details.st_mode) or details.st_size > MAX_ARCHIVE:
            fail("source archive must be a bounded regular file")
        with os.fdopen(descriptor, "rb", closefd=False) as input_file, target.open("xb") as output:
            remaining = MAX_ARCHIVE + 1
            while remaining:
                chunk = input_file.read(min(1024 * 1024, remaining))
                if not chunk:
                    break
                output.write(chunk)
                remaining -= len(chunk)
    finally:
        os.close(descriptor)
    if target.stat().st_size > MAX_ARCHIVE:
        fail("source archive exceeds size limit")
    return target


def checked_archive(path, expected_sha, expected_bytes, version):
    if not SHA.fullmatch(expected_sha):
        fail("expected a complete lowercase SHA-256")
    if not 0 < expected_bytes <= MAX_ARCHIVE:
        fail("invalid archive size")
    if path.stat().st_size != expected_bytes:
        fail("archive size mismatch")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest != expected_sha:
        fail("archive SHA-256 mismatch")
    if not path.name.endswith(".tar.gz"):
        fail("expected a .tar.gz archive")
    stem = path.name[:-7]
    match = re.fullmatch(rf"{PRODUCT}-linux-x86_64-([0-9a-f]{{40}})", stem)
    if not match:
        fail("invalid archive name or architecture")
    commit = match.group(1)
    with tarfile.open(path, "r:gz") as archive:
        members = archive.getmembers()
        if not members or len(members) > 4096:
            fail("archive member count out of bounds")
        files = {}
        seen = set()
        for member in members:
            name = member.name.rstrip("/")
            parts = Path(name).parts
            if (name in seen or not parts or parts[0] != stem
                    or any(part in ("", ".", "..") for part in parts)
                    or (len(parts) > 2 and not (len(parts) == 3 and parts[1] == "third-party-licenses")) or member.issym() or member.islnk()
                    or not (member.isfile() or member.isdir())
                    or member.mode & 0o7022 or member.size > MAX_MEMBER):
                fail("unsafe archive member")
            seen.add(name)
            if member.isfile():
                files[name] = member
        binary = files.get(f"{stem}/{PRODUCT}")
        info = files.get(f"{stem}/BUILD-INFO.txt")
        license_file = files.get(f"{stem}/LICENSE")
        if not all((binary, info, license_file)):
            fail("archive is missing executable, BUILD-INFO or LICENSE")
        if binary.size < 1024 or not binary.mode & stat.S_IXUSR:
            fail("invalid executable")
        lines = archive.extractfile(info).read(32768).decode("utf-8").splitlines()
        if (f"source_commit={commit}" not in lines
                or "target=x86_64-unknown-linux-gnu" not in lines
                or f"{PRODUCT} {version}" not in lines):
            fail("BUILD-INFO does not match selected release")
        return archive.extractfile(binary).read()


def install(destination, data, replace):
    if not destination.is_absolute() or destination.name != PRODUCT:
        fail("destination must be an absolute path ending in the product name")
    directory = destination.parent
    if ".." in destination.parts:
        fail("destination must not traverse a parent directory")
    current = Path(directory.anchor)
    for component in directory.parts[1:]:
        parent = current
        details = parent.lstat()
        if not stat.S_ISDIR(details.st_mode):
            fail("destination parent must be a real directory")
        if details.st_mode & 0o022 and not (details.st_mode & stat.S_ISVTX and details.st_uid == 0):
            fail("destination parent is writable by another user")
        if details.st_uid not in (0, os.geteuid()):
            fail("destination parent has an unexpected owner")
        current = current / component
        try:
            current.mkdir(mode=0o700)
        except FileExistsError:
            pass
    if not stat.S_ISDIR(directory.lstat().st_mode):
        fail("destination directory must be a real directory")
    if directory.stat().st_uid != os.geteuid() or directory.stat().st_mode & 0o022:
        fail("destination directory must be private to its owner")
    if destination.exists() or destination.is_symlink():
        details = destination.lstat()
        if not stat.S_ISREG(details.st_mode) or details.st_uid != os.geteuid():
            fail("refusing nonregular or foreign existing destination")
    if destination.exists() and not replace:
        fail("existing executable requires explicit --replace")
    previous = directory / f".{PRODUCT}.previous"
    if previous.exists() or previous.is_symlink():
        fail("previous executable exists; preserve it before another replacement")
    if shutil.disk_usage(directory).free < len(data) + 4 * 1024 * 1024:
        fail("insufficient free space for atomic installation")
    handle, temporary = tempfile.mkstemp(prefix=f".{PRODUCT}.staged-", dir=directory)
    try:
        with os.fdopen(handle, "wb") as output:
            output.write(data)
            output.flush()
            os.fchmod(output.fileno(), 0o700)
            os.fsync(output.fileno())
        if destination.exists() and replace:
            os.link(destination, previous, follow_symlinks=False)
        if replace:
            os.replace(temporary, destination)
        else:
            os.link(temporary, destination)
            os.unlink(temporary)
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--archive", type=Path, help="verified local archive")
    source.add_argument("--feed", help="explicit HTTPS release feed URL")
    source.add_argument("--feed-file", type=Path, help="local test feed manifest")
    parser.add_argument("--version", required=True, help="exact candidate version")
    parser.add_argument("--sha256", help="trusted archive SHA-256 for offline install")
    parser.add_argument("--bytes", type=int, help="trusted archive byte count")
    parser.add_argument("--destination", type=Path, default=Path.home() / ".local/bin" / PRODUCT)
    parser.add_argument("--replace", action="store_true", help="replace installed executable and retain previous")
    args = parser.parse_args()
    if platform.system() != "Linux" or platform.machine() != "x86_64" or os.geteuid() == 0:
        fail("run as an unprivileged user on GNU/Linux x86_64")
    with tempfile.TemporaryDirectory(prefix="ftlnav-install-") as folder:
        if args.archive:
            if args.sha256 is None or args.bytes is None:
                fail("offline install requires --sha256 and --bytes from a trusted manifest")
            archive = copy_archive(args.archive, folder)
            expected_sha, expected_bytes = args.sha256, args.bytes
        else:
            if args.sha256 or args.bytes:
                fail("feed supplies archive digest and size")
            if args.feed_file:
                feed = json.loads(args.feed_file.read_text(encoding="utf-8"))
            else:
                feed_path = Path(folder) / "feed.json"
                download(args.feed, feed_path)
                feed = json.loads(feed_path.read_text(encoding="utf-8"))
            if (feed.get("product") != PRODUCT or feed.get("version") != args.version
                    or feed.get("target") != "x86_64-unknown-linux-gnu"):
                fail("feed release does not match requested product, version or platform")
            if args.feed_file:
                source = Path(feed.get("archive_path", ""))
                if not source.is_absolute():
                    fail("local fixture feed requires an absolute archive_path")
                archive = copy_archive(source, folder)
            else:
                url = feed.get("archive_url", "")
                basename = url.rsplit("/", 1)[-1]
                if not re.fullmatch(rf"{PRODUCT}-linux-x86_64-[0-9a-f]{{40}}\.tar\.gz", basename):
                    fail("invalid archive URL name")
                if urllib.parse.urlsplit(url).netloc != urllib.parse.urlsplit(args.feed).netloc:
                    fail("archive URL must use the same host as the release feed")
                archive = Path(folder) / basename
                download(url, archive)
            expected_sha, expected_bytes = feed["sha256"], feed["bytes"]
        data = checked_archive(archive, expected_sha, expected_bytes, args.version)
    with tempfile.TemporaryDirectory(prefix="ftlnav-verify-") as folder:
        probe = Path(folder) / PRODUCT
        probe.write_bytes(data)
        probe.chmod(0o700)
        import subprocess
        result = subprocess.run([probe, "--version"], text=True, capture_output=True, timeout=5)
        if result.returncode or result.stdout.strip() != f"{PRODUCT} {args.version}":
            fail("executable version differs from BUILD-INFO")
    install(args.destination, data, args.replace)
    print(json.dumps({"product": PRODUCT, "version": args.version,
                      "destination": str(args.destination), "sha256": expected_sha,
                      "previous": str(args.destination.parent / f".{PRODUCT}.previous") if args.replace else None}, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, tarfile.TarError, KeyError, UnicodeError, TimeoutError, urllib.error.URLError) as error:
        print(f"{PRODUCT} install: {error}", file=sys.stderr)
        sys.exit(1)
