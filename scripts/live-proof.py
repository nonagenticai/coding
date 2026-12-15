#!/usr/bin/env python3
"""Live no-bash proof for the multi-Python-source -> single-Rust-repo loop (#106).

Drives the coding service over HTTP only (no shell, no bash, no command job): a workspace
created from a Rust target repository with two Python service repositories imported as
protected read-only roots, search/symbols/read, analysis, a target edit, the format job with
its changed-file apply, a multi-slice evaluate (Rust target + both Python slices), repo_create,
github_op delivery to the new repository and PR feedback through POST /api/github.

    CODING_URL=https://<coding-host> python3 scripts/live-proof.py \
        --evidence docs/evidence/no-bash-loop.json

Exit 0 = every scenario passed; 1 = a scenario failed (evidence is still written).
"""

from __future__ import annotations

import argparse
import base64
import gzip
import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

TERMINAL = {"succeeded", "failed", "cancelled", "unsupported", "timed_out"}


class ProofFailure(RuntimeError):
    """A scenario assertion failed; evidence is still written."""


class Coding:
    def __init__(self, base_url: str, tenant: str, token: str | None, timeout: int):
        self.base = base_url.rstrip("/")
        self.tenant = tenant
        self.token = token
        self.timeout = timeout

    def request(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        expected: tuple[int, ...] = (200, 201, 202),
    ) -> tuple[int, dict | list | None]:
        url = f"{self.base}{path}"
        data = None if body is None else json.dumps(body).encode("utf-8")
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("x-tenant-id", self.tenant)
        req.add_header("accept", "application/json")
        if data is not None:
            req.add_header("content-type", "application/json")
        if self.token:
            req.add_header("authorization", f"Bearer {self.token}")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as response:
                status = response.status
                raw = response.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as error:
            status = error.code
            raw = error.read().decode("utf-8", "replace")
        parsed = None
        if raw.strip():
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                parsed = None
        if status not in expected:
            raise ProofFailure(
                f"{method} {path} answered {status}, expected {expected}: {raw[:600]}"
            )
        return status, parsed


class Proof:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.run_id = args.run_id or datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
        self.coding = Coding(args.url, args.tenant, args.token, args.request_timeout)
        self.steps: list[dict] = []
        self.jobs: list[dict] = []
        self.kinds: list[str] = []
        self.evidence: dict = {
            "scenario": "no-bash multi-Python-source -> single-Rust-repo loop",
            "unit": "nonagenticai/coding#106",
            "run_id": self.run_id,
            "url": "<configured coding service url>",
            "tenant": args.tenant,
            "started_at": datetime.now(timezone.utc).isoformat(),
        }

    def redact(self, text: str) -> str:
        base = self.args.url.rstrip("/")
        if (
            base
            and "://" in base
            and "127.0.0.1" not in base
            and "localhost" not in base
        ):
            return text.replace(base, "<coding-url>").replace(
                base.split("://", 1)[1], "<coding-host>"
            )
        return text

    def excerpt(self, value):
        if isinstance(value, (dict, list)):
            text = self.redact(json.dumps(value))
            if len(text) > 1200:
                return {"truncated": True, "preview": text[:1200]}
            return json.loads(text)
        if isinstance(value, str):
            value = self.redact(value)
            if len(value) > 600:
                return value[:600]
        return value

    def step(
        self, name: str, method: str, path: str, body: dict | None, expected
    ) -> tuple[int, dict | list | None]:
        status, response = self.coding.request(method, path, body, expected)
        self.steps.append(
            {
                "name": name,
                "method": method,
                "path": path,
                "status": status,
                "response": self.excerpt(response),
            }
        )
        print(f"  ok {name} ({method} {path} -> {status})", flush=True)
        return status, response

    def submit(self, name: str, kind: str, input_body: dict) -> str:
        body = {
            "kind": kind,
            "input": input_body,
            "idempotency_key": f"nbproof-{self.run_id}-{name}",
        }
        _, response = self.step(f"submit_{name}", "POST", "/api/jobs", body, (202,))
        job_id = response["id"]
        self.kinds.append(kind)
        self.jobs.append({"name": name, "id": job_id, "kind": kind})
        return job_id

    def wait(self, name: str, job_id: str) -> dict:
        deadline = time.monotonic() + self.args.job_timeout
        while True:
            _, response = self.coding.request(
                "POST", "/api/jobs/status", {"id": job_id}, (200,)
            )
            status = response.get("status")
            if status in TERMINAL:
                self.jobs_record(job_id, response)
                if status != "succeeded":
                    raise ProofFailure(
                        f"job {name} ({job_id}) ended {status}: "
                        f"{json.dumps(response.get('error') or response.get('result'))[:800]}"
                    )
                return response
            if time.monotonic() >= deadline:
                raise ProofFailure(
                    f"job {name} ({job_id}) did not finish in {self.args.job_timeout}s"
                )
            time.sleep(self.args.poll_interval)

    def jobs_record(self, job_id: str, job: dict) -> None:
        for entry in self.jobs:
            if entry["id"] == job_id:
                entry["status"] = job.get("status")
                result = job.get("result") or {}
                entry["checks"] = [
                    {
                        "name": check.get("name"),
                        "source": check.get("source"),
                        "status": check.get("status"),
                    }
                    for check in (result.get("checks") or [])
                ][:40]
                if result.get("tests"):
                    entry["tests"] = result["tests"]
                if result.get("summary"):
                    entry["summary"] = result["summary"]
                if job.get("error"):
                    entry["error"] = job["error"]
                break

    def run(self) -> None:
        c = self.coding
        target_repo = self.args.target_repo
        source_a = self.args.source_a
        source_b = self.args.source_b

        # 1. OpenAPI: both docs endpoints serve identical path sets.
        print("1. openapi", flush=True)
        _, docs = self.step("openapi_docs", "GET", "/docs/openapi.json", None, (200,))
        _, api = self.step("openapi_api", "GET", "/api/openapi.json", None, (200,))
        docs_paths = sorted((docs or {}).get("paths", {}))
        api_paths = sorted((api or {}).get("paths", {}))
        if docs_paths != api_paths:
            raise ProofFailure(
                "docs/openapi.json and /api/openapi.json path sets differ"
            )
        self.evidence["openapi"] = {"paths": len(docs_paths), "identical": True}

        # 2. Workspace from the Rust target repository (writable root "").
        print("2. workspace", flush=True)
        _, ws = self.step(
            "workspace_create",
            "POST",
            "/api/workspaces",
            {
                "name": f"no-bash-proof-{self.run_id}",
                "from": {
                    "kind": "git",
                    "repo": target_repo,
                    "ref": self.args.target_ref,
                },
            },
            (201,),
        )
        ws_id = ws["id"]

        # 3. Two Python services imported as protected read-only roots.
        print("3. protected imports", flush=True)
        for name, repo, root in (
            ("import_source_a", source_a, "sources/a"),
            ("import_source_b", source_b, "sources/b"),
        ):
            _, response = self.step(
                name,
                "POST",
                "/api/workspaces/import",
                {
                    "id": ws_id,
                    "from": {"kind": "git", "repo": repo, "ref": self.args.source_ref},
                    "prefix": root,
                    "read_only": True,
                    "expected_revision": ws["revision"],
                },
                (200,),
            )
            ws = response

        _, status = self.step(
            "workspace_status", "POST", "/api/workspaces/status", {"id": ws_id}, (200,)
        )
        roots = {entry["root"]: entry for entry in status.get("roots", [])}
        for root in ("", "sources/a", "sources/b"):
            if root not in roots:
                raise ProofFailure(f"workspace roots missing {root!r}: {sorted(roots)}")
        for root in ("sources/a", "sources/b"):
            if roots[root].get("read_only") is not True:
                raise ProofFailure(f"root {root!r} is not read_only: {roots[root]}")
        if roots[""].get("read_only") is not False:
            raise ProofFailure(f"root '' is not writable: {roots['']}")
        revision = status["revision"]

        # 4. A mutation under a protected root is refused with path_protected, no bump.
        print("4. protected refusal", flush=True)
        status_code, error = self.step(
            "protected_apply_refused",
            "POST",
            "/api/workspaces/apply",
            {
                "id": ws_id,
                "expected_revision": revision,
                "ops": [
                    {"op": "write", "path": "sources/a/hack.py", "text": "x = 1\n"}
                ],
            },
            (409,),
        )
        if status_code != 409 or error["error"]["code"] != "path_protected":
            raise ProofFailure(f"protected apply was not path_protected: {error}")
        _, after = c.request("POST", "/api/workspaces/status", {"id": ws_id}, (200,))
        if after["revision"] != revision:
            raise ProofFailure(
                "a refused protected apply changed the workspace revision"
            )

        # 5. Search, symbols and read across the protected roots.
        print("5. search/symbols/read", flush=True)
        hits_by_root = {}
        for root in ("sources/a", "sources/b"):
            _, response = self.step(
                f"search_{root.replace('/', '_')}",
                "POST",
                "/api/workspaces/search",
                {
                    "id": ws_id,
                    "pattern": "def |class ",
                    "regex": True,
                    "path_prefix": root,
                    "max_results": 5,
                },
                (200,),
            )
            hits = response.get("hits", [])
            if not hits:
                raise ProofFailure(f"search under {root} returned no hits")
            hits_by_root[root] = hits
        _, outline = self.step(
            "symbols_source_a",
            "POST",
            "/api/workspaces/symbols",
            {"id": ws_id, "path_prefix": "sources/a"},
            (200,),
        )
        if not outline.get("symbols"):
            raise ProofFailure("symbols under sources/a returned no symbols")
        sample = hits_by_root["sources/a"][0]["path"]
        _, read = self.step(
            "read_source_a",
            "POST",
            "/api/workspaces/read",
            {"id": ws_id, "path": sample},
            (200,),
        )
        if not read.get("files") or not read["files"][0].get("text"):
            raise ProofFailure(f"read of {sample} returned no text")

        # 6. Analyze both Python roots in one multi-source job.
        print("6. analyze (multi-source python)", flush=True)
        analyze_id = self.submit(
            "analyze_sources",
            "analyze",
            {
                "sources": [
                    {
                        "name": "source-a",
                        "profile": "python",
                        "root": "sources/a",
                        "source": {
                            "kind": "workspace",
                            "id": ws_id,
                            "revision": revision,
                        },
                    },
                    {
                        "name": "source-b",
                        "profile": "python",
                        "root": "sources/b",
                        "source": {
                            "kind": "workspace",
                            "id": ws_id,
                            "revision": revision,
                        },
                    },
                ],
                "analyze": {"families": ["structure", "complexity", "dependency"]},
            },
        )
        analyze_job = self.wait("analyze_sources", analyze_id)
        analysis = (analyze_job.get("result") or {}).get("analysis") or []
        if len(analysis) != 2:
            raise ProofFailure(
                f"analyze returned {len(analysis)} source reports, expected 2"
            )
        for report in analysis:
            families = {
                entry.get("family"): entry.get("status")
                for entry in report.get("families", [])
            }
            if not families or any(
                status not in {"ran", "failed", "unsupported"}
                for status in families.values()
            ):
                raise ProofFailure(f"analyze report malformed: {report}")

        # 7. Edit the Rust target: write a new test file, then format + apply changed files.
        print("7. target edit + format apply", flush=True)
        unformatted = (
            "#[test]\n"
            "fn proof_marker() {\n"
            "    let   value=1+2;\n"
            "    assert_eq!(value, 3);\n"
            "}\n"
        )
        _, applied = self.step(
            "apply_target_edit",
            "POST",
            "/api/workspaces/apply",
            {
                "id": ws_id,
                "expected_revision": status["revision"],
                "ops": [
                    {
                        "op": "write",
                        "path": "tests/proof_marker.rs",
                        "text": unformatted,
                    }
                ],
            },
            (200,),
        )
        revision = applied["revision"]
        format_id = self.submit(
            "format_target",
            "format",
            {
                "source": {"kind": "workspace", "id": ws_id, "revision": revision},
                "profile": "rust",
            },
        )
        format_job = self.wait("format_target", format_id)
        result = format_job.get("result") or {}
        changed = result.get("files") or []
        if not changed:
            raise ProofFailure(
                f"format job returned no changed files: {result.get('summary')}"
            )
        ops = []
        for entry in changed:
            if entry.get("encoding") != "gzip+base64":
                raise ProofFailure(f"unexpected format file encoding: {entry}")
            gz = base64.b64decode(entry["data"])
            decoded = gzip.decompress(gz).decode("utf-8")
            if "1 + 2" not in decoded:
                raise ProofFailure(
                    f"format did not normalise {entry['path']}: {decoded!r}"
                )
            ops.append(
                {
                    "op": "write",
                    "path": entry["path"],
                    "base64": entry["data"],
                    "encoding": "gzip+base64",
                }
            )
        _, formatted = self.step(
            "apply_format_files",
            "POST",
            "/api/workspaces/apply",
            {
                "id": ws_id,
                "expected_revision": revision,
                "ops": ops,
            },
            (200,),
        )
        revision = formatted["revision"]
        if not any(entry["path"] == "tests/proof_marker.rs" for entry in changed):
            raise ProofFailure(
                f"format did not report tests/proof_marker.rs: {[e['path'] for e in changed]}"
            )

        # 8. Multi-slice evaluate: Rust target + both protected Python roots, trial edit only.
        print("8. multi-slice evaluate", flush=True)
        eval_input = {
            "sources": [
                {
                    "name": "target",
                    "profile": "rust",
                    "source": {"kind": "workspace", "id": ws_id, "revision": revision},
                },
                {
                    "name": "source-a",
                    "profile": "python",
                    "root": "sources/a",
                    "source": {"kind": "workspace", "id": ws_id, "revision": revision},
                },
                {
                    "name": "source-b",
                    "profile": "python",
                    "root": "sources/b",
                    "source": {"kind": "workspace", "id": ws_id, "revision": revision},
                },
            ],
            "evaluate": {
                "target": "target",
                "expected_revision": revision,
                "kind": "test",
                "changes": [
                    {
                        "op": "write",
                        "path": "tests/proof_eval.rs",
                        "text": "#[test]\nfn proof_eval_ok() {\n    assert!(true);\n}\n",
                    }
                ],
            },
        }
        evaluate_id = self.submit("evaluate_slices", "evaluate", eval_input)
        evaluate_job = self.wait("evaluate_slices", evaluate_id)
        eval_result = evaluate_job.get("result") or {}
        checks = eval_result.get("checks") or []
        failed_checks = [check for check in checks if check.get("status") != "passed"]
        if failed_checks:
            raise ProofFailure(f"evaluate checks not all passed: {failed_checks}")
        sources_seen = {check.get("source") for check in checks if check.get("source")}
        for expected_source in ("target", "source-a", "source-b"):
            if expected_source not in sources_seen:
                raise ProofFailure(
                    f"evaluate did not run slice {expected_source!r}; saw {sorted(sources_seen)}"
                )
        diff = (
            eval_result.get("diff")
            or (eval_result.get("evaluate") or {}).get("diff")
            or {}
        )
        if "tests/proof_eval.rs" not in (diff.get("added") or []):
            raise ProofFailure(
                f"evaluate diff does not report tests/proof_eval.rs: {diff}"
            )
        _, after_eval = c.request(
            "POST", "/api/workspaces/status", {"id": ws_id}, (200,)
        )
        if after_eval["revision"] != revision:
            raise ProofFailure("evaluate mutated the workspace revision")

        # 9. Create a new sandbox repository and deliver the workspace root "" to it.
        print("9. repo_create + deliver", flush=True)
        new_repo = f"conveyor-coding/no-bash-proof-{self.run_id}"
        create_id = self.submit(
            "repo_create",
            "repo_create",
            {
                "repo_create": {
                    "repo": new_repo,
                    "private": True,
                    "description": f"#{106} no-bash live proof fixture",
                }
            },
        )
        create_job = self.wait("repo_create", create_id)
        created = create_job.get("result") or {}
        if created.get("repo") != new_repo:
            raise ProofFailure(f"repo_create returned {created}")
        default_branch = created.get("default_branch") or "main"

        deliver_id = self.submit(
            "deliver",
            "github_op",
            {
                "source": {"kind": "workspace", "id": ws_id, "revision": revision},
                "output": {
                    "repo": new_repo,
                    "base": default_branch,
                    "branch_prefix": "coding/no-bash-proof",
                    "title": "No-bash proof: Rust target slice from protected Python sources",
                    "body": "Delivered by scripts/live-proof.py over coding HTTP only.",
                    "commit_message": f"proof: no-bash target slice ({self.run_id})",
                },
            },
        )
        deliver_job = self.wait("deliver", deliver_id)
        delivered = deliver_job.get("result") or {}
        pr_number = delivered.get("pr_number")
        pr_url = delivered.get("pr_url")
        if not pr_number or not pr_url:
            raise ProofFailure(f"delivery result has no PR: {delivered}")

        # 10. PR feedback through the typed gateway; protected sources are not in the commit.
        print("10. github gateway feedback", flush=True)
        _, pr = self.step(
            "gateway_pulls_get",
            "POST",
            "/api/github",
            {"op": "pulls_get", "repo": new_repo, "pull_number": pr_number},
            (200,),
        )
        if pr.get("state") not in ("open",):
            raise ProofFailure(f"delivered PR is not open: {pr.get('state')}")
        _, files = self.step(
            "gateway_pulls_list_files",
            "POST",
            "/api/github",
            {
                "op": "pulls_list_files",
                "repo": new_repo,
                "pull_number": pr_number,
                "per_page": 100,
            },
            (200,),
        )
        names = [entry.get("filename", "") for entry in files]
        if any(name.startswith("sources/") for name in names):
            raise ProofFailure(f"protected source files leaked into the PR: {names}")
        if "tests/proof_marker.rs" not in names:
            raise ProofFailure(
                f"target edit tests/proof_marker.rs missing from PR files: {names[:20]}"
            )
        if "Cargo.toml" not in names:
            raise ProofFailure(f"target Cargo.toml missing from PR files: {names[:20]}")
        _, comment = self.step(
            "gateway_pulls_comment",
            "POST",
            "/api/github",
            {
                "op": "pulls_comment",
                "repo": new_repo,
                "pull_number": pr_number,
                "body": f"No-bash proof run {self.run_id}: {self.args.url}",
            },
            (200,),
        )

        if "command" in self.kinds:
            raise ProofFailure("the engineering loop submitted a command job")

        self.evidence.update(
            {
                "workspace_id": ws_id,
                "workspace_revision": revision,
                "roots": [
                    {"root": root, "read_only": entry.get("read_only")}
                    for root, entry in sorted(roots.items())
                ],
                "jobs": self.jobs,
                "kinds": self.kinds,
                "pr": {
                    "repo": new_repo,
                    "number": pr_number,
                    "url": pr_url,
                    "branch": delivered.get("branch"),
                },
                "comment": {"id": comment.get("id"), "url": comment.get("html_url")},
                "pr_files": names,
                "no_command_job": True,
                "steps": self.steps,
                "finished_at": datetime.now(timezone.utc).isoformat(),
                "passed": True,
            }
        )

    def write(self) -> None:
        path = Path(self.args.evidence)
        path.parent.mkdir(parents=True, exist_ok=True)
        if not self.evidence.get("finished_at"):
            self.evidence["finished_at"] = datetime.now(timezone.utc).isoformat()
            self.evidence["steps"] = self.steps
            self.evidence["jobs"] = self.jobs
            self.evidence["kinds"] = self.kinds
        path.write_text(json.dumps(self.evidence, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--url", default=os.environ.get("CODING_URL", "http://127.0.0.1:8687")
    )
    parser.add_argument("--tenant", default=os.environ.get("CODING_TENANT", "conveyor"))
    parser.add_argument("--token", default=os.environ.get("CODING_TOKEN"))
    parser.add_argument("--evidence", default="docs/evidence/no-bash-loop.json")
    parser.add_argument(
        "--run-id",
        default=None,
        help="suffix for created resources; default UTC timestamp",
    )
    parser.add_argument("--target-repo", default="conveyor-coding/py2rs-fixture-svc-rs")
    parser.add_argument("--target-ref", default="main")
    parser.add_argument("--source-a", default="conveyor-coding/py2rs-fixture-svc")
    parser.add_argument(
        "--source-b", default="conveyor-coding/aa-feature-capstone-fixture"
    )
    parser.add_argument("--source-ref", default="main")
    parser.add_argument("--request-timeout", type=int, default=120)
    parser.add_argument("--job-timeout", type=int, default=1800)
    parser.add_argument("--poll-interval", type=float, default=5.0)
    args = parser.parse_args()

    proof = Proof(args)
    try:
        proof.run()
    except Exception as error:  # noqa: BLE001 - the harness records every failure class
        proof.evidence["passed"] = False
        proof.evidence["error"] = str(error)
        if not isinstance(error, ProofFailure):
            proof.evidence["error_type"] = type(error).__name__
        proof.write()
        print(f"FAILED: {error}", file=sys.stderr)
        return 1
    proof.write()
    print(f"PASS: evidence written to {args.evidence}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
