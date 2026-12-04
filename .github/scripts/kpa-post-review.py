#!/usr/bin/env python3
"""Post KPA's review of a pull request (from .github/workflows/kpa-review.yml).

Reads the review the KPA job wrote (status, head, body, comments), and:

- skips it if the pull request is closed or its head is no longer the
  reviewed commit, since a newer run reviews the new head;
- keeps inline only the comments on lines GitHub shows in the pull
  request's diff, and moves the rest into the review's summary;
- posts one COMMENT review on the reviewed commit, falling back to the
  summary alone if GitHub still rejects an inline comment;
- collapses earlier KPA reviews of the pull request into a note pointing at
  this one, and hides their inline comments as outdated.

Reviews that failed aren't posted: the failed job is the signal. Uses only the
Python standard library and GITHUB_TOKEN (pull-requests: write).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request

MARKER = "<!-- kpa-review head={head} -->"
MARKER_RE = re.compile(r"<!-- kpa-review head=([0-9a-f]{40})( superseded)? -->")
HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
BOT = "github-actions[bot]"
LIMIT = 65000


class GitHub:
    def __init__(self, api: str, graphql: str, token: str):
        self.api, self.graphql_url, self.token = api.rstrip("/"), graphql, token

    def request(self, method: str, url: str, body: dict | None = None):
        if not url.startswith("http"):
            url = self.api + url
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(url, data=data, method=method, headers={
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/json",
            "User-Agent": "kpa-post-review"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            text = resp.read().decode()
            return (json.loads(text) if text else None), resp.headers.get("Link", "")

    def get(self, path: str):
        return self.request("GET", path)[0]

    def paginate(self, path: str) -> list:
        items: list = []
        url = path + ("&" if "?" in path else "?") + "per_page=100"
        while url:
            page, link = self.request("GET", url)
            items += page
            match = re.search(r'<([^>]+)>;\s*rel="next"', link)
            url = match.group(1) if match else ""
        return items

    def graphql(self, query: str, variables: dict):
        result = self.request("POST", self.graphql_url,
                              {"query": query, "variables": variables})[0]
        if result.get("errors"):
            raise RuntimeError(json.dumps(result["errors"]))
        return result["data"]


def diff_lines(files: list[dict]) -> dict[str, set[int]]:
    """path -> the new-side lines GitHub shows in the pull request's diff."""
    lines: dict[str, set[int]] = {}
    for entry in files:
        shown = lines.setdefault(entry["filename"], set())
        new = 0
        for line in (entry.get("patch") or "").splitlines():
            match = HUNK_RE.match(line)
            if match:
                new = int(match.group(1))
            elif new and line.startswith(("+", " ")):
                shown.add(new)
                new += 1
    return lines


def split_comments(comments: list[dict], shown: dict[str, set[int]]):
    inline, other = [], []
    for comment in comments:
        ok = comment.get("line") in shown.get(comment.get("path"), set())
        (inline if ok else other).append(comment)
    return inline, other


def with_extra(body: str, extra: list[dict], footer: str) -> str:
    """The summary, plus comments GitHub can't show inline, plus the footer."""
    parts = [body]
    if extra:
        entries = [f"_On `{c['path']}` line {c['line']}._\n\n{c['body']}" for c in extra]
        parts.append(f"<details open><summary>Comments GitHub can't show inline "
                     f"({len(extra)})</summary>\n\n" + "\n\n---\n\n".join(entries)
                     + "\n\n</details>")
    text = "\n\n".join(parts)
    if len(text) + len(footer) > LIMIT:
        text = text[:LIMIT - len(footer) - 40].rstrip() + "\n\n_(truncated)_"
    return text + footer


def supersede(gh: GitHub, repo: str, pr: int, review: dict, new_head: str, new_url: str):
    old_head = MARKER_RE.search(review["body"]).group(1)
    for comment in gh.paginate(f"/repos/{repo}/pulls/{pr}/reviews/{review['id']}/comments"):
        try:
            gh.graphql("mutation($id: ID!) { minimizeComment(input: {subjectId: $id, "
                       "classifier: OUTDATED}) { clientMutationId } }",
                       {"id": comment["node_id"]})
        except (RuntimeError, urllib.error.HTTPError) as err:
            print(f"kpa-post-review: couldn't hide comment {comment['id']}: {err}",
                  file=sys.stderr)
    old = MARKER_RE.sub("", review["body"]).strip()
    body = (f"_Superseded by [KPA's review of {new_head[:12]}]({new_url})._\n\n"
            f"<details><summary>This review</summary>\n\n{old}\n\n</details>\n\n"
            + MARKER.format(head=old_head).replace(" -->", " superseded -->"))
    if len(body) > LIMIT:
        body = (f"_Superseded by [KPA's review of {new_head[:12]}]({new_url})._\n\n"
                + MARKER.format(head=old_head).replace(" -->", " superseded -->"))
    gh.request("PUT", f"/repos/{repo}/pulls/{pr}/reviews/{review['id']}", {"body": body})


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--review", required=True, help="the KPA job's review JSON")
    parser.add_argument("--pr", required=True, type=int)
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY"))
    parser.add_argument("--run-url", default="", help="link to the workflow run")
    args = parser.parse_args(argv)
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if not token or not args.repo:
        parser.error("need GITHUB_TOKEN and --repo (or GITHUB_REPOSITORY)")
    api = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    gh = GitHub(api, os.environ.get("GITHUB_GRAPHQL_URL", api.rstrip("/") + "/graphql"), token)

    with open(args.review) as f:
        review = json.load(f)
    head, status = review["head"], review.get("status")
    if status == "failed":
        print("kpa-post-review: the review failed; nothing to post")
        return 0
    pull = gh.get(f"/repos/{args.repo}/pulls/{args.pr}")
    if pull["state"] != "open" or pull["head"]["sha"] != head:
        print(f"kpa-post-review: pull request #{args.pr} is {pull['state']} at "
              f"{pull['head']['sha'][:12]}, not {head[:12]}; not posting")
        return 0

    earlier = [r for r in gh.paginate(f"/repos/{args.repo}/pulls/{args.pr}/reviews")
               if (r.get("user") or {}).get("login") == BOT and r.get("body")
               and (m := MARKER_RE.search(r["body"])) and not m.group(2)]
    shown = diff_lines(gh.paginate(f"/repos/{args.repo}/pulls/{args.pr}/files"))
    inline, extra = split_comments(review.get("comments") or [], shown)
    footer = ((f"\n\n<sub>[Workflow run]({args.run_url})</sub>" if args.run_url else "")
              + "\n\n" + MARKER.format(head=head))
    payload = {"commit_id": head, "event": "COMMENT",
               "body": with_extra(review["body"], extra, footer), "comments": inline}
    try:
        posted = gh.request("POST", f"/repos/{args.repo}/pulls/{args.pr}/reviews", payload)[0]
    except urllib.error.HTTPError as err:
        if err.code != 422 or not inline:
            raise
        print(f"kpa-post-review: GitHub rejected the inline comments "
              f"({err.read().decode(errors='replace')[:300]}); posting them in the summary")
        extra, inline = extra + inline, []
        payload.update(body=with_extra(review["body"], extra, footer), comments=[])
        posted = gh.request("POST", f"/repos/{args.repo}/pulls/{args.pr}/reviews", payload)[0]
    print(f"kpa-post-review: posted {posted['html_url']} ({len(inline)} inline, "
          f"{len(extra)} in the summary)")

    for old in earlier:
        try:
            supersede(gh, args.repo, args.pr, old, head, posted["html_url"])
        except urllib.error.HTTPError as err:
            print(f"kpa-post-review: couldn't collapse review {old['id']}: {err}",
                  file=sys.stderr)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write(f"KPA posted [its review]({posted['html_url']}) of {head[:12]}: "
                    f"{len(inline)} inline comments, {len(extra)} in the summary.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
