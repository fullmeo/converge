"""
test_convergence.py
Magnus 15 x OpenClaw - Convergence Test Scenario

Measures convergence improvement across 3 iterations for three distinct
task categories:

REST API (general code, syntactic mode)
Crypto utility (spec-constrained, PKCS/FIPS markers)
Data pipeline (minimalism / coherence stress test)
For each scenario:

Records Recognition, Inevitability, Coherence per iteration
Confirms score improves (or plateaus at CONVERGED) over iterations
Shows the feedback loop working
Asserts final verdict is CONVERGED or PARTIAL (sanity check)
Run:
python test_convergence.py
python test_convergence.py --verbose # show full result objects
python test_convergence.py --json # emit JSON summary

No LLM keys required (syntactic mode).
"""

import argparse
import json
import sys
import textwrap
from dataclasses import asdict
from typing import List, Tuple

from converge import (
    ConvergeValidator,
    ConvergeResult,
    ConvergeLoop,
    THRESHOLDS,
    VERDICT_CONVERGED,
    VERDICT_PARTIAL,
    VERDICT_NON_CONVERGED,
)


def _extract_keywords(intent: str) -> list:
    """Extract keywords from intent for debug display."""
    import re
    # Extract MUST/SHOULD requirements and key terms
    keywords = set()
    # Get all words >= 4 chars
    keywords.update(re.findall(r'\b\w{4,}\b', intent.lower()))
    # Extract function-like names
    keywords.update(re.findall(r'\b\w+\(\w*\)', intent))
    return sorted(keywords)


def _debug_keywords(intent: str, code: str, iteration: int) -> None:
    """Show keyword matching debug info."""
    import re
    keywords = _extract_keywords(intent)
    code_lower = code.lower()
    
    matched = []
    missing = []
    for kw in keywords:
        if kw.lower() in code_lower:
            matched.append(kw)
        else:
            missing.append(kw)
    
    pct = len(matched) * 100 // max(len(keywords), 1)
    print(f"[DEBUG] Keywords ({len(keywords)}): {keywords[:8]}...")
    print(f"Iter {iteration}: {len(matched)}/{len(keywords)} keywords matched ({pct}%)", end="")
    if missing:
        print(f"   Missing: {missing[:6]}")
    else:
        print()

# ====================================================================
# Scenario 1 - REST API
# ====================================================================
SCENARIO_1_INTENT = """
Build a REST API for a task management system using Flask.
MUST define function health() returning JSON with status field.
MUST define function list_tasks() returning all tasks as JSON array.
MUST define function create_task() accepting JSON body with title field, returning 201.
MUST define function delete_task() accepting task id and returning 204.
MUST include function _err() for consistent error handling.
SHOULD use type hints on route functions.
"""

SCENARIO_1_CODES = [
    # iter 1 - bare minimum
    textwrap.dedent("""
from flask import Flask
app = Flask(__name__)
tasks = []

@app.route('/tasks')
def get_tasks():
    return str(tasks)

@app.route('/tasks', methods=['POST'])
def add_task():
    tasks.append({})
    return 'ok'
"""),

    # iter 2 - better structure, missing validation + errors
    textwrap.dedent("""
# Task management REST API - iteration 2
from flask import Flask, request, jsonify
app = Flask(__name__)
_tasks = {}
_nid = 1

@app.route('/health')
def health():
    return jsonify({"status": "ok"})

@app.route('/tasks', methods=['GET'])
def list_tasks():
    return jsonify(list(_tasks.values()))

@app.route('/tasks', methods=['POST'])
def create_task():
    global _nid
    data = request.get_json()
    task = {"id": _nid, "title": data.get("title")}
    _tasks[_nid] = task
    _nid += 1
    return jsonify(task), 201

@app.route('/tasks/<int:tid>', methods=['DELETE'])
def delete_task(tid):
    _tasks.pop(tid, None)
    return '', 204
"""),

    # iter 3 - complete, validated, consistent
    textwrap.dedent("""
# Task management REST API - iteration 3 (full CRUD with validation)
from flask import Flask, request, jsonify

app = Flask(__name__)
_tasks: dict = {}
_next_id: int = 1


def _err(msg: str, code: int):
    return jsonify({"error": msg}), code


@app.route('/health', methods=['GET'])
def health():
    return jsonify({"status": "ok"})


@app.route('/tasks', methods=['GET'])
def list_tasks():
    return jsonify(list(_tasks.values()))


@app.route('/tasks', methods=['POST'])
def create_task():
    global _next_id
    try:
        data = request.get_json(force=True)
    except Exception:
        return _err("Invalid JSON", 400)
    if not data or not data.get("title"):
        return _err("'title' is required", 400)
    task = {"id": _next_id, "title": data["title"], "done": False}
    _tasks[_next_id] = task
    _next_id += 1
    return jsonify(task), 201


@app.route('/tasks/<int:tid>', methods=['DELETE'])
def delete_task(tid: int):
    if tid not in _tasks:
        return _err(f"Task {tid} not found", 404)
    del _tasks[tid]
    return '', 204
"""),
]

# ====================================================================
# Scenario 2 - Crypto utility (PKCS markers)
# ====================================================================
SCENARIO_2_INTENT = """
Implement an RSA-2048 signing utility in Python.
MUST define function sign(private_key, message) returning bytes using PKCS1v15 padding and SHA256 hash.
MUST define function verify(public_key, message, signature) returning bool.
MUST use cryptography library with padding.PKCS1v15() and hashes.SHA256().
MUST handle exceptions with ValueError for invalid arguments.
SHOULD use type hints on function signatures.
"""

SCENARIO_2_CODES = [
    # iter 1 - wrong algorithm, no errors
    textwrap.dedent("""
# PKCS signing utility - iteration 1 (wrong algorithm)
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes

def sign(private_key, message):
    return private_key.sign(message, padding.PSS(mgf=padding.MGF1(hashes.SHA512()),
                             salt_length=padding.PSS.MAX_LENGTH), hashes.SHA512())

def verify(public_key, message, sig):
    public_key.verify(sig, message, padding.PSS(mgf=padding.MGF1(hashes.SHA512()),
                      salt_length=padding.PSS.MAX_LENGTH), hashes.SHA512())
    return True
"""),

    # iter 2 - right padding, wrong hash
    textwrap.dedent("""
# PKCS#1 v1.5 RSA signing - iteration 2 (correct padding, wrong hash)
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from typing import Tuple

def sign(private_key, message: bytes) -> bytes:
    return private_key.sign(message, padding.PKCS1v15(), hashes.SHA512())

def verify(public_key, message: bytes, signature: bytes) -> bool:
    try:
        public_key.verify(signature, message, padding.PKCS1v15(), hashes.SHA512())
        return True
    except Exception:
        return False
"""),

    # iter 3 - fully compliant: PKCS1v15 + SHA-256 + error handling
    textwrap.dedent("""
# PKCS#1 v1.5 RSA signing - iteration 3 (fully spec-compliant)
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature


def sign(private_key, message: bytes) -> bytes:
    if private_key is None:
        raise ValueError("private_key must not be None")
    if not message:
        raise ValueError("message must not be empty")
    return private_key.sign(message, padding.PKCS1v15(), hashes.SHA256())


def verify(public_key, message: bytes, signature: bytes) -> bool:
    if public_key is None or message is None or signature is None:
        raise ValueError("Arguments must not be None")
    try:
        public_key.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
        return True
    except InvalidSignature:
        return False
    except Exception as exc:
        raise ValueError(f"Verification error: {exc}") from exc
"""),
]

# ====================================================================
# Scenario 3 - Data pipeline (coherence / minimalism test)
# ====================================================================
SCENARIO_3_INTENT = """
Build a data transformation pipeline for CSV files.
MUST define function read_csv(path) returning List of Dict.
MUST define function filter_rows(rows, predicate) returning filtered List.
MUST define function rename_columns(rows, mapping) returning renamed List.
MUST define function cast_types(rows, type_map) returning casted List.
MUST define function write_csv(rows, path) for output.
MUST handle FileNotFoundError gracefully.
SHOULD use functional style (no classes).
"""

SCENARIO_3_CODES = [
    # iter 1 - inconsistent, bloated
    textwrap.dedent("""
# CSV data pipeline - iteration 1 (inconsistent, bloated OOP)
import csv, os, json

class PipelineManager:
    def __init__(self):
        self.data = []
        self.transformations = []
        self.config = {}
        self.logger = None
        self.errors = []
        self.stats = {}

    def loadFile(self, filePath):
        with open(filePath) as f:
            reader = csv.DictReader(f)
            for Row in reader:
                self.data.append(Row)

    def applyTransformations(self):
        for t in self.transformations:
            self.data = [t(r) for r in self.data]

    def writeOutput(self, outputPath):
        if self.data:
            with open(outputPath, 'w') as f:
                writer = csv.DictWriter(f, fieldnames=self.data[0].keys())
                writer.writeheader()
                writer.writerows(self.data)

mgr = PipelineManager()
"""),

    # iter 2 - functional but incomplete error handling
    textwrap.dedent("""
# CSV data pipeline - iteration 2 (functional, incomplete error handling)
import csv
from typing import List, Dict, Callable

def read_csv(path: str) -> List[Dict]:
    with open(path) as f:
        return list(csv.DictReader(f))

def filter_rows(rows: List[Dict], predicate: Callable) -> List[Dict]:
    return [r for r in rows if predicate(r)]

def rename_columns(rows: List[Dict], mapping: Dict[str, str]) -> List[Dict]:
    return [{mapping.get(k, k): v for k, v in r.items()} for r in rows]

def write_csv(rows: List[Dict], path: str) -> None:
    if not rows:
        return
    with open(path, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)
"""),

    # iter 3 - complete, functional, minimal, consistent error handling
    textwrap.dedent("""
# CSV data pipeline - iteration 3 (complete, functional, error handling)
import csv
from typing import List, Dict, Callable, Any


def read_csv(path: str) -> List[Dict[str, Any]]:
    try:
        with open(path, newline='') as f:
            return list(csv.DictReader(f))
    except FileNotFoundError:
        raise FileNotFoundError(f"Input file not found: {path}")
    except Exception as exc:
        raise RuntimeError(f"Error reading CSV: {exc}")


def filter_rows(rows: List[Dict], predicate: Callable[[Dict], bool]) -> List[Dict]:
    return [r for r in rows if predicate(r)]


def rename_columns(rows: List[Dict], mapping: Dict[str, str]) -> List[Dict]:
    if not rows:
        return rows
    return [{mapping.get(k, k): v for k, v in r.items()} for r in rows]


def cast_types(rows: List[Dict], type_map: Dict[str, type]) -> List[Dict]:
    result = []
    for row in rows:
        new_row = {}
        for k, v in row.items():
            if k in type_map:
                try:
                    new_row[k] = type_map[k](v)
                except (ValueError, TypeError):
                    new_row[k] = v
            else:
                new_row[k] = v
        result.append(new_row)
    return result


def write_csv(rows: List[Dict], path: str) -> None:
    if not rows:
        return
    try:
        with open(path, 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=rows[0].keys())
            writer.writeheader()
            writer.writerows(rows)
    except Exception as exc:
        raise RuntimeError(f"Error writing CSV: {exc}")
"""),
]


def run_scenario(name: str, intent: str, codes: List[str], verbose: bool = False, debug: bool = False) -> Tuple[bool, List[ConvergeResult]]:
    """Run a scenario and return (success, results)."""
    print(f"\n=== {name} ===")
    
    if debug:
        keywords = _extract_keywords(intent)
        print(f"[DEBUG] Keywords ({len(keywords)}): {keywords[:12]}...")
    
    validator = ConvergeValidator()
    results = []

    for i, code in enumerate(codes, 1):
        result = validator.validate(code, intent)
        result.iteration = i
        results.append(result)

        if debug:
            _debug_keywords(intent, code, i)

        if verbose:
            print(f"\n--- Iteration {i} ---")
            print(f"Verdict: {result.verdict}")
            print(f"Recognition: {result.scores.recognition:.1f}")
            print(f"Inevitability: {result.scores.inevitability:.1f}")
            print(f"Coherence: {result.scores.coherence:.1f}")
        else:
            print(f"Iter {i}: {result.verdict} | R:{result.scores.recognition:.0f} I:{result.scores.inevitability:.0f} C:{result.scores.coherence:.0f}")

    # Check that scores generally improve or plateau
    for i in range(1, len(results)):
        prev = results[i-1].scores
        curr = results[i].scores

        # At least one pillar should not decrease
        declined = (
            curr.recognition < prev.recognition and
            curr.inevitability < prev.inevitability and
            curr.coherence < prev.coherence
        )
        if declined:
            print(f"WARNING: Scores declined from iter {i} to {i+1}")

    # Final verdict should be CONVERGED or PARTIAL
    final_verdict = results[-1].verdict
    success = final_verdict in (VERDICT_CONVERGED, VERDICT_PARTIAL)
    print(f"Final: {final_verdict} ({'PASS' if success else 'FAIL'})")

    return success, results


def main():
    parser = argparse.ArgumentParser(description="Run convergence tests")
    parser.add_argument("--verbose", "-v", action="store_true", help="Show full results")
    parser.add_argument("--json", "-j", action="store_true", help="Output JSON summary")
    parser.add_argument("--debug", "-d", action="store_true", help="Show keyword matching debug info")
    args = parser.parse_args()

    # Mode banner — detect actual mode from a probe validator
    _probe = ConvergeValidator()
    if _probe.mode == "llm":
        mode_label = "[LLM] CONVERGE — claude-3-5-sonnet"
    else:
        mode_label = "[HEURISTIC] SYNTACTIC FALLBACK  (set ANTHROPIC_API_KEY + PYTHONPATH=.. for LLM mode)"
    print("\n" + "=" * 60)
    print(f" Validation mode : {mode_label}")
    print("=" * 60 + "\n")

    scenarios = [
        ("REST API", SCENARIO_1_INTENT, SCENARIO_1_CODES),
        ("Crypto Utility", SCENARIO_2_INTENT, SCENARIO_2_CODES),
        ("Data Pipeline", SCENARIO_3_INTENT, SCENARIO_3_CODES),
    ]

    all_results = []
    all_passed = True

    for name, intent, codes in scenarios:
        passed, results = run_scenario(name, intent, codes, verbose=args.verbose, debug=args.debug)
        all_passed = all_passed and passed
        all_results.append((name, results))

    print("\n" + "=" * 60)
    if all_passed:
        print("ALL SCENARIOS PASSED")
    else:
        print("SOME SCENARIOS FAILED")
    print("=" * 60)

    if args.json:
        output = []
        for name, results in all_results:
            scenario_data = {
                "scenario": name,
                "iterations": [
                    {
                        "iteration": r.iteration,
                        "verdict": r.verdict,
                        "recognition": r.scores.recognition,
                        "inevitability": r.scores.inevitability,
                        "coherence": r.scores.coherence,
                    }
                    for r in results
                ]
            }
            output.append(scenario_data)
        print(json.dumps(output, indent=2))

    sys.exit(0 if all_passed else 1)


if __name__ == "__main__":
    main()
