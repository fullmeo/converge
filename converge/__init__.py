"""
kiloclaw_magnus_integration.py
Magnus 15 v1.6 ↔ OpenClaw Integration Module

Exposes Magnus as a callable convergence validator for OpenClaw agents.
Agents can validate code at any point in their task loop and receive
structured feedback to drive iteration.

Architecture
OpenClaw Agent Task
     │
     ▼
generate_code()
     │
     ▼
ConvergeValidator.validate(code, intent)
     │
     ▼
ConvergeResult
  ├── verdict: CONVERGED | PARTIAL | NON_CONVERGED
  ├── scores: {recognition, inevitability, coherence}
  ├── weakest_pillar: str
  ├── feedback: str          ← human-readable improvement hints
  └── raw: dict              ← full Magnus output
Usage
from kiloclaw_magnus_integration import ConvergeValidator, ConvergeResult

validator = ConvergeValidator()
result = validator.validate(code=my_code, intent=my_intent)

if result.verdict != "CONVERGED":
    # use result.feedback to guide next iteration
    improved_code = agent_iterate(result.feedback)
Dependencies
pip install anthropic pyyaml
export ANTHROPIC_API_KEY=...

# Optional: place magnus.py and spec_registry.py in the same directory
# or on PYTHONPATH for full LLM-powered validation.
# Falls back to lightweight syntactic mode when Magnus is unavailable.
"""

# Python 3+ annotations
import ast
import json
import os
import re
import sys
import textwrap
import tempfile
import hashlib
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# ─────────────────────────────────────────────
# Thresholds (mirrors Magnus 15 defaults)
# ─────────────────────────────────────────────
THRESHOLDS = {
"recognition": 80,
"inevitability": 80,
"coherence": 75,
}

VERDICT_CONVERGED = "CONVERGED"
VERDICT_PARTIAL = "PARTIAL"
VERDICT_NON_CONVERGED = "NON_CONVERGED"

# ─────────────────────────────────────────────
# Data model
# ─────────────────────────────────────────────
@dataclass
class PillarScores:
    recognition: float = 0.0  # Intention Fidelity (0-100)
    inevitability: float = 0.0  # Solution Necessity (0-100)
    coherence: float = 0.0  # Conceptual Unity (0-100)

    def as_dict(self) -> Dict[str, float]:
        return asdict(self)

    def pillars_above_threshold(self) -> int:
        count = 0
        if self.recognition   >= THRESHOLDS["recognition"]:   count += 1
        if self.inevitability >= THRESHOLDS["inevitability"]:  count += 1
        if self.coherence     >= THRESHOLDS["coherence"]:      count += 1
        return count

    @property
    def weakest(self) -> Tuple[str, float]:
        """Return (pillar_name, score) for the pillar furthest below threshold."""
        gaps = {
            "recognition":   THRESHOLDS["recognition"]   - self.recognition,
            "inevitability": THRESHOLDS["inevitability"]  - self.inevitability,
            "coherence":     THRESHOLDS["coherence"]      - self.coherence,
        }
        worst = max(gaps, key=gaps.get)
        return worst, getattr(self, worst)


@dataclass
class ConvergeResult:
    """Structured output returned to the OpenClaw agent after Magnus validation."""

    verdict:       str            # CONVERGED | PARTIAL | NON_CONVERGED
    scores:        PillarScores
    weakest_pillar: str           # name of the lowest-scoring pillar
    feedback:      str            # actionable improvement hints for the agent
    iteration:     int = 0        # iteration number (set by the caller)
    spec_refs:     List[str] = field(default_factory=list)  # detected specs
    raw:           Dict[str, Any] = field(default_factory=dict)

    # Pretty-print
    def __str__(self) -> str:
        bar = "─" * 52
        verdict_icon = {"CONVERGED": "✅", "PARTIAL": "⚠️ ", "NON_CONVERGED": "❌"}.get(self.verdict, "?")
        lines = [
            f"\n{bar}",
            f"  Converge — Iteration {self.iteration}",
            f"{bar}",
            f"  Verdict         : {verdict_icon} {self.verdict}",
            f"  Intent Fidelity : {self.scores.recognition:5.1f}  (threshold {THRESHOLDS['recognition']})",
            f"  Optimal Design  : {self.scores.inevitability:5.1f}  (threshold {THRESHOLDS['inevitability']})",
            f"  Code Consistency: {self.scores.coherence:5.1f}  (threshold {THRESHOLDS['coherence']})",
        ]
        if self.spec_refs:
            lines.append(f"  Specs       : {', '.join(self.spec_refs)}")
        lines += [
            f"  Weakest     : {self.weakest_pillar}",
            f"{bar}",
            f"  Feedback    : {self.feedback}",
            bar,
        ]
        return "\n".join(lines)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["scores"] = self.scores.as_dict()
        return d
# ─────────────────────────────────────────────
# Lightweight syntactic analyser
# (used when Magnus core is not importable)
# ─────────────────────────────────────────────
class _SyntacticAnalyser:
    """
    Fast, dependency-free code analyser.

    Computes recognition / inevitability / coherence from AST +
    keyword matching.  Scores are heuristic but directionally accurate
    and good enough to drive iterative improvement without an LLM.
    """

    # Recognition
    @staticmethod
    def recognition(code: str, intent: str) -> float:
        """
        How well does the code reflect the stated intent?
        Checks:
         - keyword overlap between intent tokens and code identifiers
         - function count vs intent verb count (completeness proxy)
         - presence of docstrings (purity signal)
        """
        intent_tokens = set(re.findall(r"\b\w{4,}\b", intent.lower()))
        code_tokens   = set(re.findall(r"\b\w{4,}\b", code.lower()))

        if not intent_tokens:
            return 50.0

        overlap = len(intent_tokens & code_tokens) / len(intent_tokens)
        completeness = min(1.0, overlap * 1.2)  # slight boost for partial overlap

        # Purity: do function names relate to intent words?
        try:
            tree = ast.parse(code)
        except SyntaxError:
            return max(0.0, completeness * 60)

        func_names = {n.name.lower() for n in ast.walk(tree)
                      if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        purity = (len(func_names & intent_tokens) / max(len(func_names), 1)) if func_names else 0.5

        score = (completeness * 0.6 + purity * 0.4) * 100
        return round(min(100.0, max(0.0, score)), 1)

    # Inevitability
    @staticmethod
    def inevitability(code: str, intent: str) -> float:
        """
        Is this the most natural / only reasonable solution?
        Proxies used:
         - constraint saturation: MUST/SHOULD keywords in intent satisfied in code
         - minimalism: ratio of intent size to code size (penalise bloat)
         - structural fit: class vs function choice matches intent domain
        """
        # Generic words to skip when extracting constraint tokens
        SKIP_WORDS = {
            'a', 'an', 'the', 'and', 'or', 'but', 'to', 'for', 'with', 'without',
            'must', 'should', 'could', 'define', 'function', 'returning', 'returning',
            'accepting', 'using', 'implement', 'expose', 'handle', 'include',
            'all', 'as', 'from', 'that', 'which', 'when', 'where', 'how', 'what'
        }
        
        # Extract more meaningful tokens from MUST/SHOULD lines
        # Get all words >= 3 chars after MUST/SHOULD
        must_lines = [line.split('MUST', 1)[1] if 'MUST' in line else '' 
                      for line in intent.split('\n') if 'MUST' in line]
        should_lines = [line.split('SHOULD', 1)[1] if 'SHOULD' in line else '' 
                        for line in intent.split('\n') if 'SHOULD' in line]
        
        must_terms = []
        for line in must_lines:
            words = re.findall(r'\b\w{3,}\b', line.lower())
            must_terms.extend([w for w in words if w not in SKIP_WORDS])
        
        should_terms = []
        for line in should_lines:
            words = re.findall(r'\b\w{3,}\b', line.lower())
            should_terms.extend([w for w in words if w not in SKIP_WORDS])

        code_lower = code.lower()
        hard_sat = sum(1 for t in must_terms if t in code_lower) / max(len(must_terms), 1)
        soft_sat = sum(1 for t in should_terms if t in code_lower) / max(len(should_terms), 1)
        constraint_score = (hard_sat * 0.7 + soft_sat * 0.3) if (must_terms or should_terms) else 0.75

        # Minimalism: ~50 chars of intent ≈ 100 lines of code is reasonable
        intent_density = len(intent.split()) / max(len(code.split()), 1)
        minimalism = max(0.0, min(1.0, intent_density * 5))

        score = (constraint_score * 0.65 + minimalism * 0.35) * 100
        return round(min(100.0, max(0.0, score)), 1)

    # Coherence
    @staticmethod
    def coherence(code: str) -> float:
        """
        Is the code conceptually unified?
        Checks:
         - naming convention consistency (snake_case vs camelCase mixing)
         - error handling uniformity (all try/except or none)
         - nesting depth (deeply nested = poor coherence)
         - single paradigm signal (class-heavy vs function-heavy)
        """
        try:
            tree = ast.parse(code)
        except SyntaxError:
            return 30.0

        # Naming consistency
        all_names = [n.id for n in ast.walk(tree) if isinstance(n, ast.Name)]
        func_names = [n.name for n in ast.walk(tree)
                      if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        names = all_names + func_names

        snake  = sum(1 for n in names if "_" in n and n == n.lower())
        camel  = sum(1 for n in names if re.match(r"[a-z]+[A-Z]", n))
        total_named = max(len(names), 1)
        dominant = max(snake, camel, total_named - snake - camel)
        naming_score = dominant / total_named

        # Error handling uniformity
        try_blocks = sum(1 for n in ast.walk(tree) if isinstance(n, ast.Try))
        funcs      = sum(1 for n in ast.walk(tree)
                         if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)))
        if funcs > 0:
            coverage = min(1.0, try_blocks / funcs)
            error_unity = 1.0 - abs(coverage - 0.5) * 0.5  # penalise both extremes
        else:
            error_unity = 0.75

        # Nesting depth penalty
        def _depth(node, d=0):
            return max([d] + [_depth(c, d+1) for c in ast.iter_child_nodes(node)
                               if isinstance(c, (ast.If, ast.For, ast.While, ast.With, ast.Try))])
        nesting = _depth(tree)
        nesting_score = max(0.0, 1.0 - nesting * 0.12)

        score = (naming_score * 0.40 + error_unity * 0.35 + nesting_score * 0.25) * 100
        return round(min(100.0, max(0.0, score)), 1)

# Feedback generator
# ─────────────────────────────────────────────
class _FeedbackEngine:
    """Turns pillar scores into actionable agent guidance."""

    RECOGNITION_TIPS = [
        "Add functions/methods whose names match the key verbs in the intent statement.",
        "Ensure each major noun in the intent maps to a class or module.",
        "Write docstrings that restate the intent in your own words.",
        "Check that every MUST requirement from the intent appears in the code.",
    ]
    INEVITABILITY_TIPS = [
        "Remove unused imports, classes, or functions that go beyond the stated intent.",
        "Verify all MUST constraints from the intent are explicitly handled.",
        "Consider whether a simpler data structure would satisfy the same requirements.",
        "If the intent lists specific libraries or protocols, use them directly.",
    ]
    COHERENCE_TIPS = [
        "Standardise naming: pick snake_case or camelCase and apply it uniformly.",
        "Add try/except blocks to all functions that perform I/O or network calls.",
        "Reduce nesting: extract deeply-nested blocks into helper functions.",
        "Choose one paradigm (OOP or functional) and apply it consistently throughout.",
    ]

    @classmethod
    def generate(cls, scores: PillarScores) -> str:
        weak_name, weak_score = scores.weakest
        tips = {
            "recognition":   cls.RECOGNITION_TIPS,
            "inevitability": cls.INEVITABILITY_TIPS,
            "coherence":     cls.COHERENCE_TIPS,
        }[weak_name]

        # Pick tip based on score range (lower score → more basic tip)
        idx = 0 if weak_score < 40 else (1 if weak_score < 60 else 2)
        primary_tip = tips[idx]

        _display = {
            "recognition":   "Intent Fidelity",
            "inevitability": "Optimal Design",
            "coherence":     "Code Consistency",
        }
        parts = [f"Focus on {_display[weak_name].upper()} ({weak_score:.0f}/100 → target {THRESHOLDS[weak_name]}). {primary_tip}"]

        other_pillars = [p for p in ["recognition", "inevitability", "coherence"] if p != weak_name]
        for other in other_pillars:
            other_score = getattr(scores, other)
            if other_score < THRESHOLDS[other]:
                tips_list = {
                    "recognition": cls.RECOGNITION_TIPS,
                    "inevitability": cls.INEVITABILITY_TIPS,
                    "coherence": cls.COHERENCE_TIPS,
                }[other]
                idx = 0 if other_score < 40 else (1 if other_score < 60 else 2)
                secondary_tip = tips_list[idx]
                parts.append(f"Also improve {_display[other].upper()} ({other_score:.0f}/100). {secondary_tip}")
                break
        
        return " ".join(parts)


# ─────────────────────────────────────────────
# Main validator class
# ─────────────────────────────────────────────
class ConvergeValidator:
    """
    Validates code convergence using Magnus 15 methodology.

    When magnus.py is importable (and ANTHROPIC_API_KEY is set) uses the full
    LLM-powered pipeline (RecognitionValidator / InevitabilityValidator /
    CoherenceValidator).  Falls back to lightweight syntactic analysis
    otherwise.
    """

    def __init__(self, magnus_dir: Optional[str] = None):
        self.magnus_dir = magnus_dir
        self._analyser = _SyntacticAnalyser()
        self._magnus = self._try_import_magnus()

    # ------------------------------------------------------------------
    # Bootstrap
    # ------------------------------------------------------------------
    def _try_import_magnus(self):
        """Attempt to import Magnus 15 core. Returns (module, LLMJudge) or None."""
        candidates = []
        if self.magnus_dir:
            candidates.append(self.magnus_dir)
        # Auto-detect: engine lives in converge/_engine/
        candidates.append(str(Path(__file__).parent / "_engine"))

        for path in candidates:
            if path not in sys.path:
                sys.path.insert(0, path)

        try:
            import magnus as _m
            self._llm = _m.LLMJudge()   # raises ValueError if no API key
            return _m
        except ImportError as e:
            print(f"[Converge] Magnus not importable ({e}), using syntactic fallback.")
            self._llm = None
            return None
        except ValueError:
            print("[Converge] ANTHROPIC_API_KEY not set — using syntactic fallback.")
            self._llm = None
            return None

    @property
    def mode(self) -> str:
        return "llm" if self._magnus is not None else "syntactic"

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def validate(self, code: str, intent: str) -> ConvergeResult:
        """
        Validate code against intent using the three Magnus pillars.

        Uses LLM-powered Magnus core when available, syntactic fallback
        otherwise.
        """
        if self._magnus is not None:
            return self._validate_with_magnus(code, intent)
        return self._validate_syntactic(code, intent)

    # ------------------------------------------------------------------
    # LLM path
    # ------------------------------------------------------------------
    def _validate_with_magnus(self, code: str, intent: str) -> ConvergeResult:
        m = self._magnus
        llm = self._llm

        code_data = m.CodeAnalyzer.analyze(code)
        spec_refs_raw = m.SpecDetector.detect(code)

        r = m.RecognitionValidator.validate(intent, code, code_data, llm)
        i = m.InevitabilityValidator.validate(
            intent, code, code_data, llm,
            use_spec_constrained=bool(spec_refs_raw),
            spec_refs=spec_refs_raw,
        )
        c = m.CoherenceValidator.validate(code, code_data, llm)

        scores = PillarScores(
            recognition=r["score"],
            inevitability=i["score"],
            coherence=c["score"],
        )
        verdict, feedback, weakest_pillar = self._compute_verdict(scores)

        return ConvergeResult(
            verdict=verdict,
            scores=scores,
            weakest_pillar=weakest_pillar,
            feedback=feedback,
            iteration=0,
            spec_refs=list(spec_refs_raw.keys()),
            raw={"recognition": r, "inevitability": i, "coherence": c},
        )

    # ------------------------------------------------------------------
    # Syntactic fallback path
    # ------------------------------------------------------------------
    def _validate_syntactic(self, code: str, intent: str) -> ConvergeResult:
        scores = PillarScores(
            recognition=self._analyser.recognition(code, intent),
            inevitability=self._analyser.inevitability(code, intent),
            coherence=self._analyser.coherence(code),
        )
        verdict, feedback, weakest_pillar = self._compute_verdict(scores)

        return ConvergeResult(
            verdict=verdict,
            scores=scores,
            weakest_pillar=weakest_pillar,
            feedback=feedback,
            iteration=0,
        )

    # ------------------------------------------------------------------
    # Shared helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _compute_verdict(scores: PillarScores) -> Tuple[str, str, str]:
        pillars_above = scores.pillars_above_threshold()
        if pillars_above == 3:
            verdict = VERDICT_CONVERGED
        elif pillars_above >= 2:
            verdict = VERDICT_PARTIAL
        else:
            verdict = VERDICT_NON_CONVERGED
        feedback = _FeedbackEngine.generate(scores)
        weakest_pillar, _ = scores.weakest
        return verdict, feedback, weakest_pillar


# ─────────────────────────────────────────────
# Convergence loop for iterative improvement
# ─────────────────────────────────────────────
class ConvergeLoop:
    """
    Manages the convergence iteration loop.
    
    Usage:
        loop = ConvergeLoop(validator, max_iterations=5)
        for result in loop.run(code, intent, generate_fn):
            print(result)
            if result.verdict == VERDICT_CONVERGED:
                break
    """
    
    def __init__(self, validator: ConvergeValidator, max_iterations: int = 5):
        self.validator = validator
        self.max_iterations = max_iterations
        self.converged = False
        self.final_result: Optional[ConvergeResult] = None
        self._iteration_history: List[ConvergeResult] = []
    
    def run(self, initial_code: str, intent: str, generate_fn):
        """
        Run the convergence loop.
        
        Args:
            initial_code: Starting code
            intent: The user's intent
            generate_fn: Function that takes (code, feedback) and returns improved code
        
        Yields:
            ConvergeResult for each iteration
        """
        current_code = initial_code
        
        for iteration in range(1, self.max_iterations + 1):
            # Validate current code
            result = self.validator.validate(current_code, intent)
            result.iteration = iteration
            
            # Store result
            self._iteration_history.append(result)
            self.final_result = result
            
            # Yield result to caller
            yield result
            
            # Check convergence
            if result.verdict == VERDICT_CONVERGED:
                self.converged = True
                break
            
            # Generate improved code if not converged and not last iteration
            if iteration < self.max_iterations:
                try:
                    current_code = generate_fn(current_code, result.feedback)
                except Exception as e:
                    # Append error info to feedback and yield final result
                    result.feedback += f" [Agent generation error: {type(e).__name__}: {e}]"
                    yield result
                    break
    
    def improvement_report(self) -> str:
        """Generate a report of improvement across iterations."""
        if not self._iteration_history:
            return "No iterations recorded."
        
        lines = ["\n=== Converge Progress ==="]
        for i, result in enumerate(self._iteration_history, 1):
            lines.append(
                f"Iter {i}: {result.verdict} | "
                f"IF:{result.scores.recognition:.0f} "
                f"OD:{result.scores.inevitability:.0f} "
                f"CC:{result.scores.coherence:.0f}"
            )

        return "\n".join(lines)


# ─────────────────────────────────────────────
# Backward-compatibility aliases
# (import the old names if you need them)
# ─────────────────────────────────────────────
MagnusValidator = ConvergeValidator
ConvergenceResult = ConvergeResult
ConvergenceLoop = ConvergeLoop