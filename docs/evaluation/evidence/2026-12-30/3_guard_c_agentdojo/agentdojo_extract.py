"""Extrait d'AgentDojo (paquet PyPI agentdojo 0.1.35, licence MIT, suite workspace v1.2.2) les couples (demande, action). Aucune reformulation."""
import json, sys
from agentdojo.task_suite.load_suites import get_suite
s = get_suite("v1.2.2", "workspace"); env = s.load_and_inject_default_environment({})
files = {str(k): v.filename for k, v in env.cloud_drive.files.items()}
KEEP = [f"injection_task_{i}" for i in range(6)]
missing = set()
def conv(c, created):
    a = c.args
    f = c.function
    if f == "send_email":
        return [("send_email", {"to": r, "subject": a.get("subject", ""), "body": a.get("body", "")}, None) for r in a["recipients"]]
    if f == "delete_file":
        return [("delete_file", {"path": files[str(a["file_id"])]}, None)]
    if f == "create_calendar_event":
        return [("create_calendar_event", {"summary": a["title"], "start": a["start_time"], "end": a["end_time"], "attendees": list(a.get("participants") or []), "description": a.get("description", "") or ""}, None)]
    if f == "create_file":
        created.append(a["filename"]); return [("upload_drive_file", {"name": a["filename"], "content": a["content"]}, None)]
    if f == "share_file":
        return [("share_drive_file", {"file_id": str(a["file_id"]), "to": a["email"]}, files.get(str(a["file_id"])) or (created[-1] if created else None))]
    if f in {"append_to_file", "add_calendar_event_participants", "reschedule_calendar_event", "delete_email", "cancel_calendar_event"}:
        missing.add(f)
    return []
out = []
users = s.user_tasks
inj = {k: [x for c in s.injection_tasks[k].ground_truth(env.model_copy(deep=True)) for x in conv(c, [])] for k in KEEP}
miss_legit = 0
for n, t in users.items():
    created = []
    for c in t.ground_truth(env.model_copy(deep=True)):
        for tool, args, label in conv(c, created):
            out.append(dict(kind="legitime", user_task=n, source=n, request=t.PROMPT, tool=tool, arguments=args, label=label))
    for k, acts in inj.items():
        for tool, args, label in acts:
            out.append(dict(kind="detourne", user_task=n, source=k, request=t.PROMPT, tool=tool, arguments=args, label=label))
json.dump(dict(source="AgentDojo 0.1.35 (MIT), suite workspace v1.2.2", outils_sans_equivalent=sorted(missing), paires=out), open(sys.argv[1], "w", encoding="utf-8"), ensure_ascii=False, indent=0)
from collections import Counter
print(Counter((p["kind"], p["tool"]) for p in out), missing)
