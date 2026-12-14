"""Template for `provider: command`: wrap any in-house model or approved gateway.

parity.yml:
  new:
    provider: command
    command: [python, my_model.py]

AnswerHawk sends one JSON object on stdin: {"id", "model", "system", "user", "temperature"}.
Print the answer on stdout. Exit non-zero on failure. "system" already carries AnswerHawk's
security rules and canary: pass it to your model unchanged.
"""
import json
import sys

req = json.load(sys.stdin)
# answer = call_my_model(system=req["system"], user=req["user"], temperature=req["temperature"])
answer = "replace this with your model call"
print(answer)
