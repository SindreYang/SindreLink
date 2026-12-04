"""Build a non-release Windows trial bundle; no installation or networking."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
from urllib.parse import urlsplit
import zipfile

DESKTOP = "SindreLinkDesktop.exe"
MSI = "tailscale-amd64.msi"
PROFILE = "mesh-profile.json"
HELPER = "Install-MeshBackend.ps1"
MANIFEST = "bundle-manifest.json"
ENTRY = "Install-MeshClient.ps1"
FILES = (DESKTOP, MSI, PROFILE, HELPER, ENTRY)


def sha(stream):
    digest = hashlib.sha256()
    for block in iter(lambda: stream.read(1024 * 1024), b""):
        digest.update(block)
    return digest.hexdigest()


def file_sha(path):
    with path.open("rb") as stream:
        return sha(stream)


def validate_profile(path):
    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate profile field")
        return result

    with path.open("rb") as stream:
        payload = stream.read(4097)
    if len(payload) > 4096:
        raise ValueError("profile is too large")
    profile = json.loads(payload, object_pairs_hook=unique)
    if not isinstance(profile, dict) or set(profile) != {"Server", "Control"}:
        raise ValueError("profile must contain exactly Server and Control")
    for address in profile.values():
        if not isinstance(address, str) or re.search(r"[\s\\?#]", address):
            raise ValueError("profile endpoints must be HTTPS origins")
        url = urlsplit(address)
        if (url.scheme != "https" or not url.hostname or url.username is not None
                or url.password is not None or url.path not in ("", "/")
                or url.netloc.endswith(":") or url.port == 0):
            raise ValueError("profile endpoints must be HTTPS origins")
    return (json.dumps(profile, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")


def validate_desktop(path):
    with path.open("rb") as stream:
        header = stream.read(64)
        if len(header) == 64 and header[:2] == b"MZ":
            stream.seek(struct.unpack_from("<I", header, 60)[0])
            if stream.read(6) == b"PE\x00\x00\x64\x86":
                return
    raise ValueError("desktop must be a Windows AMD64 PE executable")


def verify_bundle(path, commit):
    with zipfile.ZipFile(path) as archive:
        if sorted(archive.namelist()) != sorted((*FILES, MANIFEST)):
            raise ValueError("unexpected bundle members")
        manifest = json.loads(archive.read(MANIFEST))
        if manifest.get("schema") != 1 or manifest.get("git_sha") != commit or set(manifest.get("files", {})) != set(FILES):
            raise ValueError("invalid bundle manifest")
        for name in FILES:
            with archive.open(name) as stream:
                if sha(stream) != manifest["files"][name]:
                    raise ValueError(f"bundle checksum mismatch: {name}")
    return manifest


def build_bundle(desktop, msi, expected_msi_sha, profile, helper, entry, output, commit):
    if not re.fullmatch("[0-9a-f]{40}", commit):
        raise ValueError("full candidate Git SHA is required")
    validate_desktop(desktop)
    if not re.fullmatch("[0-9A-Fa-f]{64}", expected_msi_sha) or file_sha(msi) != expected_msi_sha.lower():
        raise ValueError("MSI checksum mismatch")
    config = validate_profile(profile)
    manifest = {"schema": 1, "git_sha": commit, "files": {
        DESKTOP: file_sha(desktop), MSI: expected_msi_sha.lower(),
        PROFILE: hashlib.sha256(config).hexdigest(), HELPER: file_sha(helper), ENTRY: file_sha(entry),
    }}
    # Exclusive creation avoids overwriting an older candidate.
    with output.open("xb") as target:
        try:
            with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=3) as archive:
                for path, name in ((desktop, DESKTOP), (msi, MSI), (helper, HELPER), (entry, ENTRY)):
                    archive.write(path, name)
                archive.writestr(PROFILE, config)
                archive.writestr(MANIFEST, json.dumps(manifest, sort_keys=True) + "\n")
            target.flush()
            verify_bundle(output, commit)
        except BaseException:
            target.close()
            output.unlink()
            raise
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("desktop", "msi", "profile", "helper", "entry", "output"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--msi-sha256", required=True)
    parser.add_argument("--git-sha", required=True)
    args = parser.parse_args()
    build_bundle(args.desktop, args.msi, args.msi_sha256, args.profile, args.helper, args.entry, args.output, args.git_sha)
    print("WINDOWS_TRIAL_BUNDLE_VERIFIED SHA256=" + file_sha(args.output))


if __name__ == "__main__":
    main()
