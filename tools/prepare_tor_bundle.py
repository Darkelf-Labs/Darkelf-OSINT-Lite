"""Download, authenticate and stage the complete official Tor Expert Bundle.
Python is required only for package builds, never at Darkelf runtime.
"""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

VERSION = "16.0.4"
TOR_VERSION = "0.4.9.18"
FINGERPRINT = "EF6E286DDA85EA2A4BA7DE684E2C6E8793298290"
KEY = "https://openpgpkey.torproject.org/.well-known/openpgpkey/torproject.org/hu/kounek7zrdx745qydx6p59t9mqjpuhdf"
ROOT = Path(__file__).resolve().parent.parent
DEST = ROOT / "wheel-data" / "data" / "share" / "darkelf-osint-lite" / "tor"
PLATFORMS = {
    ("Darwin", "arm64"): "macos-aarch64",
    ("Darwin", "x86_64"): "macos-x86_64",
    ("Linux", "aarch64"): "linux-aarch64",
    ("Linux", "x86_64"): "linux-x86_64",
    ("Windows", "AMD64"): "windows-x86_64",
}
def download(url, path):
    with urllib.request.urlopen(url, timeout=120) as response, path.open("wb") as f:
        shutil.copyfileobj(response, f)
def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()
def unique(root, name):
    matches=[p for p in root.rglob(name) if p.is_file()]
    if len(matches)!=1:
        raise RuntimeError(f"Expected one {name}; found {matches}")
    return matches[0]
def prepare():
    target=PLATFORMS.get((platform.system(),platform.machine()))
    if not target:
        raise RuntimeError(f"Unsupported Tor wheel target: {platform.system()} {platform.machine()}")
    gpg=shutil.which("gpg")
    if not gpg:
        raise RuntimeError("GnuPG is required to verify the Tor Expert Bundle before building")
    DEST.parent.mkdir(parents=True, exist_ok=True)
    # Build in an isolated staging directory, with no persistent keyring changes.
    with tempfile.TemporaryDirectory(prefix="darkelf-tor-verify-") as tmp:
        tmp=Path(tmp)
        home=tmp/"gnupg"
        home.mkdir(mode=0o700)
        name=f"tor-expert-bundle-{target}-{VERSION}.tar.gz"
        url=f"https://dist.torproject.org/torbrowser/{VERSION}/{name}"
        archive=tmp/name
        signature=tmp/(name+".asc")
        key=tmp/"tor-browser-signing-key"
        download(url,archive)
        download(url+".asc",signature)
        download(KEY,key)
        cygpath = Path(gpg).parent / "cygpath.exe"

        def gpg_path(path):
            if os.name == "nt" and cygpath.is_file():
                return subprocess.check_output(
                    [str(cygpath), "-u", str(path)],
                    text=True
                ).strip()
            return str(path)

        base=[gpg,"--batch","--homedir",gpg_path(home)]
        subprocess.run([*base,"--import",gpg_path(key)],check=True)
        result=subprocess.run([*base,"--status-fd","1","--verify",gpg_path(signature),gpg_path(archive)],
                              check=True,capture_output=True,text=True)
        valid=[line.split() for line in result.stdout.splitlines() if line.startswith("[GNUPG:] VALIDSIG ")]
        if not any(FINGERPRINT in (row[2],row[-1]) for row in valid):
            raise RuntimeError("OpenPGP signature was not made by the pinned Tor Browser Developers key")
        extracted=tmp/"verified"
        extracted.mkdir()
        with tarfile.open(archive,"r:gz") as t:
            t.extractall(extracted,filter="data")
        bin_name="tor.exe" if target.startswith("windows") else "tor"

        # Debug symbols are not required in runtime wheels.
        debug = extracted / "debug"
        if debug.is_dir():
            shutil.rmtree(debug)

        tor = extracted / "tor" / bin_name
        if not tor.is_file():
            raise RuntimeError(
                f"Tor runtime executable missing: {tor}"
            )

        geoip=unique(extracted,"geoip")
        geoip6=unique(extracted,"geoip6")
        lyrebird=unique(extracted,"lyrebird.exe" if target.startswith("windows") else "lyrebird")
        # Maturin audits the Rust binary; separately enforce glibc compatibility
        # for the prebuilt Tor files included as wheel data.
        if target.startswith("linux"):
            readelf=shutil.which("readelf")
            if not readelf:
                raise RuntimeError("readelf is required to validate bundled Linux ELF compatibility")
            for binary in extracted.rglob("*"):
                if not binary.is_file():
                    continue
                with binary.open("rb") as stream:
                    if stream.read(4)!=b"\x7fELF":
                        continue
                info=subprocess.check_output([readelf,"--version-info",str(binary)],text=True)
                versions=[tuple(map(int,m)) for m in re.findall(r"GLIBC_(\d+)\.(\d+)",info)]
                if any(v>(2,28) for v in versions):
                    raise RuntimeError(f"Official Tor binary requires glibc newer than wheel's manylinux_2_28 target: {binary}")
        # Preserve the entire verified distribution, including bundled licenses.
        files=[p for p in extracted.rglob("*") if p.is_file()]

        # Official Tor Expert Bundle redistribution notices.
        docs = extracted / "docs"

        required = {
            "tor.txt",
            "libevent.txt",
            "openssl.txt",
            "lyrebird.txt",
        }

        if any(
            p.name in ("conjure-client", "conjure-client.exe")
            for p in files
        ):
            required.add("conjure.txt")

        if target.startswith("windows"):
            required.add("zlib.txt")

        for name in sorted(required):
            notice = docs / name

            if not notice.is_file():
                raise RuntimeError(
                    f"Missing official redistribution notice: {name}"
                )

            content = notice.read_text(
                encoding="utf-8", errors="replace"
            )

            if len(content.strip()) < 100 or not re.search(
                r"copyright|licen[cs]e|permission",
                content,
                re.I
            ):
                raise RuntimeError(
                    f"Invalid redistribution notice: {name}"
                )

        legal = sorted({
            *docs.glob("*.txt"),
            *(p for p in files if any(
                token in p.name.lower()
                for token in (
                    "license", "licence", "copying",
                    "notice", "copyright"
                )
            ))
        })

        print("Official redistribution notices:")
        for notice in legal:
            print(notice.relative_to(extracted))

        manifest={"bundle_version":VERSION,"tor_version":TOR_VERSION,
                  "platform":target,"source_url":url,"archive_sha256":digest(archive),
                  "signing_fingerprint":FINGERPRINT,
                  "tor":tor.relative_to(extracted).as_posix(),
                  "geoip":geoip.relative_to(extracted).as_posix(),
                  "geoip6":geoip6.relative_to(extracted).as_posix(),
                  "lyrebird":lyrebird.relative_to(extracted).as_posix(),
                  "license_files":[p.relative_to(extracted).as_posix() for p in legal]}
        (extracted/"darkelf-bundle.json").write_text(json.dumps(manifest,indent=2)+"\n")
        shutil.copy2(signature, extracted/"upstream-bundle.asc")
        shutil.copy2(key, extracted/"upstream-signing-key")
        if os.name!="nt":
            for executable in (tor,lyrebird):
                executable.chmod(executable.stat().st_mode | 0o111)

        # Validate and repair macOS signatures after upstream GPG verification.
        if platform.system() == "Darwin":
            repaired = []

            for binary in sorted(extracted.rglob("*")):
                if not binary.is_file() or binary.is_symlink():
                    continue

                kind = subprocess.check_output(
                    ["/usr/bin/file", "-b", str(binary)],
                    text=True
                )

                if "Mach-O" not in kind:
                    continue

                result = subprocess.run(
                    ["/usr/bin/codesign", "--verify",
                     "--strict", str(binary)],
                    capture_output=True
                )

                if result.returncode != 0:
                    print(f"Repairing macOS signature: {binary.name}")
                    subprocess.run(
                        ["/usr/bin/codesign", "--force",
                         "--sign", "-", str(binary)],
                        check=True
                    )
                    repaired.append(
                        binary.relative_to(extracted).as_posix()
                    )

                subprocess.run(
                    ["/usr/bin/codesign", "--verify",
                     "--strict", "--verbose=2", str(binary)],
                    check=True
                )

            manifest["macos_adhoc_resigned"] = repaired
            (extracted/"darkelf-bundle.json").write_text(
                json.dumps(manifest, indent=2) + "\n"
            )

        # Stage only this bundle, never change user's system Tor.
        staging=DEST.with_name("tor.new")
        if staging.exists():
            shutil.rmtree(staging)
        shutil.copytree(extracted,staging,symlinks=False)
        if DEST.exists():
            shutil.rmtree(DEST)
        staging.rename(DEST)
        print(f"Verified signed official Tor Expert Bundle {VERSION} ({target}); SHA256 {manifest['archive_sha256']}")
        print(f"Bundled Tor: {DEST / manifest['tor']}")
        print(f"Bundled transport: {DEST / manifest['lyrebird']}")
if __name__=="__main__":
    prepare()
