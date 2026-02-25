"""
example_agent.py
OpenClaw Agent Example - REST API task with Magnus 15 convergence loop

Demonstrates:

Agent receives a task: "Create a REST API"
Agent generates code at each iteration (simulated here without an LLM
to keep the demo self-contained, but easily wired to any code-gen model)
Magnus validates convergence after each generation
Agent iterates based on Magnus feedback until CONVERGED or max iterations
Run:
python example_agent.py

No API keys required for the demo (uses syntactic validation mode).
Set ANTHROPIC_API_KEY to enable full LLM-powered Magnus scoring.
"""

import textwrap
from kiloclaw_magnus_integration import (
    MagnusValidator,
    ConvergenceLoop,
    VERDICT_CONVERGED,
)

# Task definition
# --------------------------------------------------------------------
TASK_INTENT = """
Create a REST API server in Python using Flask.

MUST expose:

GET /health -> {"status": "ok"}
GET /users -> list of users (JSON)
POST /users -> create a user, return 201
GET /users/<id> -> get user by ID, return 404 if missing
DELETE /users/<id> -> delete user, return 204
MUST handle:

JSON request bodies
HTTP error responses with descriptive messages
In-memory user store (no database required)
SHOULD include:

Input validation (name field required)
Consistent error handling pattern
Docstrings on each route
"""

# Simulated code generations (iteration 1 -> 3)
# Each is progressively better to demonstrate score improvement.
# In a real agent these would be LLM outputs.
# --------------------------------------------------------------------
CODE_ITER_1 = textwrap.dedent("""
# Basic Flask app - minimal, missing several requirements
from flask import Flask
app = Flask(__name__)

@app.route('/health')
def health():
    return {"status": "ok"}

@app.route('/users')
def users():
    return []

if __name__ == '__main__':
    app.run()
""")

CODE_ITER_2 = textwrap.dedent("""
REST API server using Flask - partial implementation.
from flask import Flask, request, jsonify

app = Flask(__name__)
user_store = {}
next_id = 1

@app.route('/health')
def health():
    return jsonify({"status": "ok"})

@app.route('/users', methods=['GET'])
def list_users():
    return jsonify(list(user_store.values()))

@app.route('/users', methods=['POST'])
def create_user():
    global next_id
    data = request.get_json()
    user = {"id": next_id, "name": data.get("name")}
    user_store[next_id] = user
    next_id += 1
    return jsonify(user), 201

if __name__ == '__main__':
    app.run(debug=True)
""").strip()

CODE_ITER_3 = textwrap.dedent("""
REST API server - Flask implementation.
Satisfies: GET/POST/DELETE /users, GET /health, JSON errors, input validation.
from flask import Flask, request, jsonify, abort

app = Flask(__name__)
_users: dict = {}
_next_id: int = 1


def _error(message: str, status: int):
    return jsonify({"error": message}), status


@app.route('/health', methods=['GET'])
def health():
    return jsonify({"status": "ok"})


@app.route('/users', methods=['GET'])
def list_users():
    return jsonify(list(_users.values()))


@app.route('/users', methods=['POST'])
def create_user():
    global _next_id
    try:
        data = request.get_json(force=True)
    except Exception:
        return _error("Invalid JSON body", 400)

    if not data or not data.get("name"):
        return _error("'name' field is required", 400)

    user = {"id": _next_id, "name": data["name"]}
    _users[_next_id] = user
    _next_id += 1
    return jsonify(user), 201


@app.route('/users/<int:user_id>', methods=['GET'])
def get_user(user_id: int):
    user = _users.get(user_id)
    if user is None:
        return _error(f"User {user_id} not found", 404)
    return jsonify(user)


@app.route('/users/<int:user_id>', methods=['DELETE'])
def delete_user(user_id: int):
    if user_id not in _users:
        return _error(f"User {user_id} not found", 404)
    del _users[user_id]
    return '', 204


if __name__ == '__main__':
    app.run(debug=False, port=5000)
""").strip()

# Map iteration -> pre-baked code
_CODE_BY_ITER = {
    1: CODE_ITER_1,
    2: CODE_ITER_2,
    3: CODE_ITER_3,
}

# "Agent" code-generation function
# In production this calls an LLM with the feedback as context.
# --------------------------------------------------------------------
_current_iter = [0]  # mutable counter via list trick


def agent_generate(current_code: str, feedback: str) -> str:
    """
    Simulate an OpenClaw agent iterating on its code based on Magnus feedback.

    In a real integration:
        response = openai.chat.completions.create(
            model="gpt-4o",
            messages=[
                {"role": "system", "content": "You are a Python API developer."},
                {"role": "user",   "content": f"Improve this code:\n{current_code}\n\nFeedback: {feedback}"},
            ]
        )
        return response.choices[0].message.content

    Here we simply return pre-baked code for demonstration.
    """
    _current_iter[0] += 1
    next_iter = min(_current_iter[0] + 1, 3)
    print(f"\n  [Agent] Applying feedback -> generating iteration {next_iter}...")
    print(f"  [Agent] Feedback applied: {feedback[:80]}...")
    return _CODE_BY_ITER.get(next_iter, _CODE_BY_ITER[3])

# Main demo
# --------------------------------------------------------------------
def main():
    print("\n" + "=" * 60)
    print(" OpenClaw x Magnus 15 - REST API Convergence Demo")
    print("=" * 60)
    print("\n Task: Build a Flask REST API with full CRUD for /users")
    print(f"\n Starting with iteration 1 code ({len(CODE_ITER_1)} chars)...")

    # Initialise validator (no magnus_dir -> syntactic mode unless magnus.py present)
    validator = MagnusValidator()

    # Create the convergence loop
    loop = ConvergenceLoop(validator, max_iterations=5)

    # Run: start with CODE_ITER_1, use agent_generate to improve
    for result in loop.run(CODE_ITER_1, TASK_INTENT, generate_fn=agent_generate):
        print(result)  # prints the formatted ConvergenceResult

        if result.verdict == VERDICT_CONVERGED:
            print("\n  [+] Agent task COMPLETE - code has converged!")
            break
    else:
        if not loop.converged:
            print(f"\n  [!] Max iterations reached. Final verdict: {loop.final_result.verdict}")

    # Print improvement progression
    print(loop.improvement_report())


if __name__ == "__main__":
    main()
