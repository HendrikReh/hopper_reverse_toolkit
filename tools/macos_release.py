"""Mac distribution shared by Folio, Fireshark, NeonDojo and Hopper Investigations."""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

TEAM_FILE = Path.home() / ".config/hendrikreh/macos-team-id"
PROFILE = "HendrikReh-Notary"


def team_id():
    """Only unconfigured releases may use the existing ad hoc signature."""
    team = os.environ.get("MACOS_TEAM_ID")
    if team is None and not os.environ.get("GITHUB_ACTIONS"):
        try:
            team = TEAM_FILE.read_text().strip()
        except FileNotFoundError:
            return None
    if team is None:
        return None
    if not re.fullmatch(r"[A-Z0-9]{10}", team):
        raise SystemExit("Expected a 10-character Apple Team ID")
    return team


def run(*args):
    subprocess.run(args, check=True)


def keychain():
    path = os.environ.get("MACOS_KEYCHAIN")
    return ["--keychain", path] if path else []


def identity(team):
    result = subprocess.check_output(
        ["security", "find-identity", "-v", "-p", "codesigning", *keychain()[1:]], text=True)
    matches = re.findall(r'([A-Fa-f0-9]{40}) "Developer ID Application: [^"\n]+ \('
                         + re.escape(team) + r'\)"', result)
    if len(matches) != 1:
        raise SystemExit(f"Expected one valid Developer ID Application identity for {team}")
    return matches[0]


def sign(path, signer):
    run("codesign", "--force", "--sign", signer, *keychain(), "--options", "runtime",
        "--timestamp", path)


def verify(path, team):
    # The leaf OID distinguishes Developer ID Application from Apple Development.
    requirement = (f'anchor apple generic and certificate leaf[subject.OU] = "{team}" '
                   'and certificate leaf[field.1.2.840.113635.100.6.1.13] exists')
    run("codesign", "--verify", "--strict", "-R=" + requirement, path)
    if path.suffix == ".app":
        run("codesign", "--verify", "--deep", "--strict", path)
        run("xcrun", "stapler", "validate", path)
        run("spctl", "--assess", "--type", "execute", "--verbose", path)


def notarize(archive):
    result = subprocess.check_output([
        "xcrun", "notarytool", "submit", archive, "--keychain-profile", PROFILE,
        *keychain(), "--wait", "--timeout", "30m", "--output-format", "json",
    ], text=True)
    response = json.loads(result)
    print("Notarization", response.get("id"), response.get("status"), flush=True)
    if response.get("status") != "Accepted":
        raise SystemExit("Apple did not accept the upload. Check the submission ID with notarytool log.")


def app_zip(app, archive, team, helpers=()):
    """Sign from the inside out. Only promote an archive verified after extraction."""
    def pack(output):
        run("ditto", "-c", "-k", "--sequesterRsrc", "--keepParent", app, output)

    with tempfile.TemporaryDirectory(dir=archive.parent) as tmp:
        stage = Path(tmp)
        if team:
            signer = identity(team)
            for relative in helpers:
                sign(app / relative, signer)
            sign(app, signer)
            run("codesign", "--verify", "--deep", "--strict", app)
            submission = stage / "submission.zip"
            pack(submission)
            notarize(submission)
            run("xcrun", "stapler", "staple", app)
        else:
            print("Ad hoc Mac package. Developer ID signing is not configured for this build.")
        final = stage / "distribution.zip"
        pack(final)
        extracted = stage / "check"
        run("ditto", "-x", "-k", final, extracted)
        delivered = extracted / app.name
        if team:
            for relative in helpers:
                verify(delivered / relative, team)
            verify(delivered, team)
        else:
            run("codesign", "--verify", "--deep", "--strict", delivered)
        final.replace(archive)
