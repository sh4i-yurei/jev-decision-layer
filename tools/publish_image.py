"""Publish a local image and print the reference that anyone can pull it by.

The image is tagged and pushed with the container program named in JEV_CONTAINER (docker by
default). The registry is then asked, without credentials, for the digest of that tag, and
`<repository>@<digest>` is the only line on standard output.

Exit status: 0 published and public, 3 pushed but not public, 1 any other failure.
"""

import argparse
import http.client
import json
import os
import re
import shlex
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

# Without these a registry may answer with another form of the manifest, under another digest.
MANIFESTS = ", ".join(
    (
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    )
)
DIGEST = r"sha256:[0-9a-f]{64}"


class Failed(Exception):
    status = 1


class NotPublic(Failed):
    status = 3

    def __init__(self, repository):
        super().__init__(
            f"{repository} is pushed but not public. In the package's settings on GitHub, "
            "change its visibility to public, then run the publish job again."
        )


def container(*args):
    command = [*shlex.split(os.environ.get("JEV_CONTAINER", "docker")), *args]
    try:
        # Standard output holds only the result, so the program's own goes to standard error.
        done = subprocess.run(command, stdout=sys.stderr, check=False)
    except OSError as error:
        raise Failed(f"{args[0]} failed: {error}") from error
    if done.returncode:
        raise Failed(f"{args[0]} failed")


def ask(url, method="GET", headers=None):
    """The answer's status, headers and body, whatever the status. No credentials are added."""
    request = urllib.request.Request(url, method=method, headers=headers or {})
    try:
        try:
            answer = urllib.request.urlopen(request, timeout=30)
        except urllib.error.HTTPError as refusal:
            answer = refusal
        with answer:
            return answer.status, answer.headers, answer.read()
    except (OSError, http.client.HTTPException) as error:
        raise Failed(f"{url} did not answer: {error}") from error


def anonymous_token(challenge, repository):
    """The token that the registry's sign-in question offers to a caller with no account."""
    kind, _, rest = challenge.partition(" ")
    fields = dict(re.findall(r'(\w+)="([^"]*)"', rest))
    address = fields.get("realm")
    if kind.lower() != "bearer" or not address:
        raise Failed(f"the registry asked for a sign-in this can't answer: {challenge!r}")
    query = {key: fields[key] for key in ("service", "scope") if key in fields}
    status, _, body = ask(f"{address}?{urllib.parse.urlencode(query)}")
    if status in (401, 403):
        raise NotPublic(repository)
    if status != 200:
        raise Failed(f"the registry's token address answered {status}")
    try:
        return json.loads(body)["token"]
    except (ValueError, KeyError, TypeError) as error:
        raise Failed("the registry's token address gave no token") from error


def public_digest(repository, tag, scheme):
    host, _, path = repository.partition("/")
    url = f"{scheme}://{host}/v2/{path}/manifests/{tag}"
    headers = {"Accept": MANIFESTS}
    status, answer, _ = ask(url, "HEAD", headers)
    if status == 401:
        token = anonymous_token(answer.get("WWW-Authenticate", ""), repository)
        headers["Authorization"] = f"Bearer {token}"
        status, answer, _ = ask(url, "HEAD", headers)
    if status in (401, 403):
        raise NotPublic(repository)
    digest = answer.get("Docker-Content-Digest", "")
    if status != 200 or not re.fullmatch(DIGEST, digest):
        lacking = " without a digest" if status == 200 else ""
        raise Failed(f"the registry answered {status}{lacking} for {repository}:{tag}")
    return digest


def main():
    parser = argparse.ArgumentParser(description=__doc__.partition("\n")[0])
    parser.add_argument("image", help="the local image to publish")
    parser.add_argument("repository", help="registry address and path, without a tag")
    parser.add_argument("tag")
    parser.add_argument("--plain-http", action="store_true", help="ask the registry over HTTP")
    parser.add_argument(
        "--push-option", action="append", default=[], help="an extra option for the push"
    )
    given = parser.parse_args()
    name = f"{given.repository}:{given.tag}"
    try:
        container("tag", given.image, name)
        container("push", *given.push_option, name)
        scheme = "http" if given.plain_http else "https"
        digest = public_digest(given.repository, given.tag, scheme)
    except Failed as error:
        print(f"publish_image: {error}", file=sys.stderr)
        return error.status
    print(f"{given.repository}@{digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
