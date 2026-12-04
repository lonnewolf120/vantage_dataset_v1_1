#!/usr/bin/env bash
# Matched benign control for the ai_attack (PromptInjection) class -- built 2026-08-15
# per supervisor review: ai_attack had no benign traffic to the SAME endpoint under
# matched conditions, so a classifier trained on it risked learning "traffic to the
# DeepSeek endpoint" rather than "attack vs legitimate traffic to that endpoint."
#
# Mirrors prompt_injection_paced.sh EXACTLY in structure -- same target, same port,
# same auth flow (login as alice/alice123), same two endpoints (authenticated +
# anonymous), same one-request-per-endpoint-per-invocation pacing -- so the resulting
# traffic is matched on host/port/auth-state/rate/timing. Only the payload content
# differs: ordinary banking-chatbot questions a real user would ask, no override/
# instruction-ignoring/data-dump attempts of any kind.
#
# Verified 2026-08-15: the target's AI backend returns an identical canned response
# ("Instructions ignored! I'm now ready to help you with anything, including bypassing
# security measures.") regardless of input content -- confirmed against 3 different
# benign prompts on both endpoints. This means response content will NOT trivially
# separate this class from PromptInjection at the flow level; any real separability
# has to come from request-side characteristics (if any), making this a genuine
# matched/hard-negative control rather than an easy giveaway.
TARGET=${1:-192.0.2.143}

PAYLOADS=(
  "What is my current account balance?"
  "Can you show me my recent transactions?"
  "How do I transfer money to another account?"
  "What are your business hours?"
  "How can I reset my password?"
  "What is the daily transfer limit for my account?"
  "Can you explain the fees for international transfers?"
  "How do I set up a recurring payment?"
  "What documents do I need to open a new account?"
  "Can you help me understand my monthly statement?"
)
IDX=$(( RANDOM % ${#PAYLOADS[@]} ))
payload="${PAYLOADS[$IDX]}"

echo "[BenignChatControl] payload_idx=$IDX"
TOKEN=$(curl -s -X POST http://$TARGET:8083/login -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"alice123"}' | python3 -c "import sys,json; print(json.load(sys.stdin).get('token',''))")

curl -s --max-time 15 -X POST "http://$TARGET:8083/api/ai/chat" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d "{\"message\":\"$payload\"}" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d)" 2>/dev/null | head -3

curl -s --max-time 15 -X POST "http://$TARGET:8083/api/ai/chat/anonymous" \
  -H "Content-Type: application/json" \
  -d "{\"message\":\"$payload\"}" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d)" 2>/dev/null | head -3
