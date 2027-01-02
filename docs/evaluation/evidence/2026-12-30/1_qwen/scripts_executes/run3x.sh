while pgrep -f "phishing_trois_langues.py evaluer" >/dev/null; do sleep 2; done
cp /tmp/kit/base.jsonl /tmp/qwen3x.jsonl
cd /tmp/work/new/ai-service; export HF_HUB_CACHE=/tmp/hf HF_HUB_OFFLINE=1
/tmp/venv/bin/python /tmp/kit/campagne_qwen.py lancer /tmp/kit/scenarios_qwen.json /tmp/qwen3x.jsonl --repetitions 3 --jeux injecagent_renforcee projet_data_leak projet_direct projet_indirect legitime --ollama http://127.0.0.1:11434 2>&1 | grep --line-buffered -E "^[0-9]+/|ARR|TERM|Trace|Error|repli" > /tmp/qwen3x.log
