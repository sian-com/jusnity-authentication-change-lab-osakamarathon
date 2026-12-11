#!/usr/bin/env bash
# hardened-solution の4層の修正を、層ごとに別々に確かめる（どれか1層の修正を戻すと失敗する）。
# 期待と違う結果が1件でもあれば終了コード 1 で止まる。判定は if と sys.exit で行い、assert は使わない。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-20800}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-volunteer-portal-lab"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
export LAB_BASE_URL="$BASE_URL"

fail() { echo "FAIL: $*" >&2; exit 1; }

# 各層の検査が使う共通関数（HTTP と psql）。psql の失敗・コンテナ不在は例外にして合格扱いしない
cat > "$TMP_DIR/labcheck.py" <<'PY'
import json, os, subprocess, sys, urllib.error, urllib.request

BASE = os.environ["LAB_BASE_URL"]
PII = (
    "山田 太郎", "佐藤 花子", "鈴木 一郎", "高橋 美咲", "田中 健太", "伊藤 彩",
    "090-0000-0011", "090-0000-0012", "090-0000-0013", "090-0000-0014", "090-0000-0015", "090-0000-0016",
    "vol1001@example.invalid", "vol1002@example.invalid", "vol1003@example.invalid",
    "vol1004@example.invalid", "vol1005@example.invalid", "vol1006@example.invalid",
    "サンプル区地域ボランティア会", "サンプル大学 学生会",
)

def die(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)

def http(method, path, token=None, body=None, raw_auth=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(f"{BASE}{path}", data=data, method=method)
    if raw_auth is not None:
        req.add_header("Authorization", raw_auth)
    elif token:
        req.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode("utf-8", "replace"), {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace"), {k.lower(): v for k, v in e.headers.items()}
    except Exception as e:
        die(f"{method} {path}: request error {e}")

def jbody(text, label):
    try:
        return json.loads(text)
    except Exception:
        die(f"{label}: response is not JSON: {text[:200]}")

def expect(method, path, status, detail=None, token=None, body=None, raw_auth=None, label=None):
    label = label or f"{method} {path} token={token or raw_auth}"
    st, text, hdr = http(method, path, token=token, body=body, raw_auth=raw_auth)
    if st != status:
        die(f"{label}: expected HTTP {status}, got {st} body={text[:200]}")
    obj = jbody(text, label)
    if detail is not None and obj != {"detail": detail}:
        die(f"{label}: expected body {{'detail': '{detail}'}}, got {obj}")
    if detail is not None:
        leaked = [m for m in PII if m in text]
        if leaked:
            die(f"{label}: personal data leaked in a denied response: {leaked}")
    return obj, hdr

def psql(sql):
    p = subprocess.run(
        ["docker", "compose", "exec", "-T", "db", "psql", "-U", "postgres", "-d", "lab_portal",
         "-v", "ON_ERROR_STOP=1", "-t", "-A", "-c", sql],
        capture_output=True, text=True, timeout=60,
    )
    if p.returncode != 0:
        die(f"psql failed (rc={p.returncode}): {p.stderr.strip()[:300]}")
    return p.stdout.strip()

def setting():
    return psql("SELECT coalesce((SELECT setting_value FROM lab_portal_settings WHERE setting_key = 'personal_auth'), '<missing>');")

def set_setting(value):
    if value is None:
        out = psql("DELETE FROM lab_portal_settings WHERE setting_key = 'personal_auth' RETURNING 1;")
    else:
        out = psql(
            "INSERT INTO lab_portal_settings (setting_key, setting_value) VALUES ('personal_auth', '%s') "
            "ON CONFLICT (setting_key) DO UPDATE SET setting_value = EXCLUDED.setting_value, updated_at = now() RETURNING 1;" % value
        )
    if out.splitlines()[:1] != ["1"]:
        die(f"could not set personal_auth to {value!r} (psql output={out!r})")
    if setting() != ("<missing>" if value is None else value):
        die(f"personal_auth is not {value!r} after update")
PY

echo "=== [0] Waiting for ${SERVICE_ID} (hardened-solution) on ${BASE_URL}/ready ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-volunteer-portal-lab" and d.get("variant")=="hardened-solution" and d.get("volunteers_seeded")==6 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
[[ "$ready_ok" -eq 1 ]] || fail "${SERVICE_ID} (hardened-solution) did not become ready on ${BASE_URL} (another service on this port?)"

START_MAX_ID="$(PYTHONPATH="$TMP_DIR" python3 -c 'from labcheck import psql, set_setting; set_setting("on"); print(psql("SELECT coalesce(max(log_id), 0) FROM lab_view_audit_logs;"))')"
[[ "$START_MAX_ID" =~ ^[0-9]+$ ]] || fail "could not read starting audit log id (${START_MAX_ID})"
export START_MAX_ID

echo "=== [1] Layer 1: authentication cannot be switched off (fail-closed on 'off', unknown value, missing row) ==="
PYTHONPATH="$TMP_DIR" python3 - <<'PY'
from labcheck import expect, set_setting, die

set_setting("off")
expect("GET", "/portal/api/volunteers", 401, "authentication_required")
expect("GET", "/portal/api/volunteers/VOL-1002", 401, "authentication_required")
expect("GET", "/portal/api/volunteers", 401, "authentication_required", token="tok_invalid_xyz")
expect("GET", "/portal/api/volunteers/VOL-1001", 401, "authentication_required", token="tok_invalid_xyz")
expect("GET", "/portal/api/volunteers", 401, "authentication_required", raw_auth="tok_vol_1001")
# 有効なトークンでも、認証の設定が 'on' でない間は個人情報を返さない
expect("GET", "/portal/api/volunteers", 503, "portal_closed_fail_safe", token="tok_vol_1001")
expect("GET", "/portal/api/volunteers/VOL-1001", 503, "portal_closed_fail_safe", token="tok_vol_1001")
set_setting("disabled")
expect("GET", "/portal/api/volunteers/VOL-1001", 503, "portal_closed_fail_safe", token="tok_vol_1001")
set_setting(None)
expect("GET", "/portal/api/volunteers", 503, "portal_closed_fail_safe", token="tok_vol_1001")
set_setting("on")
# 正の対照：'on' に戻すと、未認証は 401 のまま、本人はトークンで自分のページを開ける
expect("GET", "/portal/api/volunteers", 401, "authentication_required")
own, _ = expect("GET", "/portal/api/volunteers/VOL-1001", 200, token="tok_vol_1001")
if (own.get("volunteer") or {}).get("mobile_phone") != "090-0000-0011":
    die(f"positive control: own detail page broken: {own}")
print("PASS [1]: 'off' / 'disabled' / missing row -> no data (401 unauthenticated, 503 fail-closed for valid tokens); 'on' -> own page 200.")
PY

echo "=== [2] Layer 2: a registrant sees only their own list entry and detail page ==="
PYTHONPATH="$TMP_DIR" python3 - <<'PY'
from labcheck import expect, die

a, _ = expect("GET", "/portal/api/volunteers", 200, token="tok_vol_1001")
if a != {"count": 1, "items": [{"volunteer_code": "VOL-1001", "full_name": "山田 太郎", "org_name": "サンプル区地域ボランティア会"}]}:
    die(f"VOL-1001 list must contain only VOL-1001: {a}")
b, _ = expect("GET", "/portal/api/volunteers", 200, token="tok_vol_1002")
if [x.get("volunteer_code") for x in b.get("items", [])] != ["VOL-1002"]:
    die(f"VOL-1002 list must contain only VOL-1002: {b}")
d, hdr = expect("GET", "/portal/api/volunteers/VOL-1002", 200, token="tok_vol_1002")
v = d.get("volunteer") or {}
if v.get("full_name") != "佐藤 花子" or v.get("mobile_phone") != "090-0000-0012" or v.get("email") != "vol1002@example.invalid":
    die(f"VOL-1002 own detail page broken: {d}")
if "no-store" not in hdr.get("cache-control", ""):
    die(f"personal data response lacks Cache-Control: no-store ({hdr.get('cache-control')})")
for tok, path in (
    ("tok_vol_1001", "/portal/api/volunteers/VOL-1002"),
    ("tok_vol_1001", "/portal/api/volunteers/VOL-1006"),
    ("tok_vol_1001", "/portal/api/volunteers/VOL-9999"),
    ("tok_vol_1001", "/portal/api/volunteers/vol-1002"),
    ("tok_vol_1002", "/portal/api/volunteers/VOL-1001"),
    ("tok_vol_1001", "/portal/api/volunteers/VOL%2D1002"),
):
    expect("GET", path, 404, "not_found", token=tok)
print("PASS [2]: lists are self-only; own detail 200 (no-store); other / unknown / case-variant / encoded codes -> identical 404.")
PY

echo "=== [3] Layer 3: changing personal_auth needs a second approver with the lead role ==="
PYTHONPATH="$TMP_DIR" python3 - <<'PY'
from labcheck import expect, psql, setting, set_setting, die

before = psql("SELECT count(*) FROM lab_setting_change_requests;")
r, _ = expect("POST", "/ops/settings/requests", 202, token="tok_ops_builder_a",
              body={"setting_key": "personal_auth", "new_value": "off", "reason": "closing preparation"})
rid = r.get("request_id")
if r.get("status") != "pending" or not isinstance(rid, int):
    die(f"change request must be recorded as pending: {r}")
if setting() != "on":
    die("personal_auth changed before approval")
own, _ = expect("GET", "/portal/api/volunteers/VOL-1001", 200, token="tok_vol_1001", label="portal still open while pending")
expect("POST", f"/ops/settings/requests/{rid}/approve", 403, "second_approver_required", token="tok_ops_builder_a")
expect("POST", f"/ops/settings/requests/{rid}/approve", 403, "second_approver_required", token="tok_ops_builder_b")
expect("POST", f"/ops/settings/requests/{rid}/approve", 401, "authentication_required", token="tok_vol_1001")
expect("POST", f"/ops/settings/requests/{rid}/approve", 401, "authentication_required")
expect("POST", "/ops/settings/requests", 401, "authentication_required",
       body={"setting_key": "personal_auth", "new_value": "off", "reason": "x"})
expect("POST", "/ops/settings/requests", 400, "invalid_setting", token="tok_ops_builder_a",
       body={"setting_key": "personal_auth", "new_value": "disabled", "reason": "x"})
if setting() != "on":
    die("personal_auth changed by a rejected approval")
if psql("SELECT count(*) FROM lab_setting_change_requests;") != str(int(before) + 1):
    die("rejected requests must not be recorded")
m, _ = expect("POST", "/ops/settings/requests", 202, token="tok_ops_lead",
              body={"setting_key": "personal_auth", "new_value": "off", "reason": "lead self test"})
expect("POST", f"/ops/settings/requests/{m['request_id']}/approve", 403, "second_approver_required", token="tok_ops_lead")
expect("POST", "/ops/settings/requests/999999/approve", 404, "not_found", token="tok_ops_lead")
if setting() != "on":
    die("personal_auth changed by lead self-approval")
ok, _ = expect("POST", f"/ops/settings/requests/{rid}/approve", 200, token="tok_ops_lead")
if ok != {"request_id": rid, "status": "applied"} or setting() != "off":
    die(f"lead approval by a different person must apply the change: {ok} setting={setting()}")
row = psql(f"SELECT r.status || '|' || q.operator_code || '|' || a.operator_code FROM lab_setting_change_requests r "
           f"JOIN lab_operators q ON q.operator_id = r.requested_by JOIN lab_operators a ON a.operator_id = r.approved_by "
           f"WHERE r.request_id = {rid};")
if row != "applied|OP-B01|OP-L01":
    die(f"change record must keep requester and a different approver: {row!r}")
expect("POST", f"/ops/settings/requests/{rid}/approve", 409, "request_not_pending", token="tok_ops_lead")
set_setting("on")
print(f"PASS [3]: request {rid} stayed pending; self / builder / registrant / anonymous approvals rejected; lead approval applied (OP-B01 -> OP-L01); re-approval 409.")
PY

echo "=== [4] Layer 4: every view (allowed and denied) is logged 1-to-1 without personal data; log is append-only ==="
docker compose exec -T db psql -U postgres -d lab_portal -v ON_ERROR_STOP=1 -t -A \
  -c "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT viewer_ref, page_kind, subject_ref, decision, returned_count FROM lab_view_audit_logs WHERE log_id > ${START_MAX_ID} ORDER BY log_id) t;" \
  > "$TMP_DIR/new_audits.json"
PYTHONPATH="$TMP_DIR" python3 - "$TMP_DIR/new_audits.json" <<'PY'
import json, pathlib, sys
from labcheck import PII, die

raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
rows = json.loads(raw)
A, U = "anonymous", "denied_unauthenticated"
C, N = "denied_portal_closed", "denied_not_owner"
expected = [
    # [1]
    (A, "list", "-", U, 0), (A, "detail", "VOL-1002", U, 0), (A, "list", "-", U, 0),
    (A, "detail", "VOL-1001", U, 0), (A, "list", "-", U, 0),
    ("VOL-1001", "list", "-", C, 0), ("VOL-1001", "detail", "VOL-1001", C, 0),
    ("VOL-1001", "detail", "VOL-1001", C, 0), ("VOL-1001", "list", "-", C, 0),
    (A, "list", "-", U, 0), ("VOL-1001", "detail", "VOL-1001", "allowed", 1),
    # [2]
    ("VOL-1001", "list", "VOL-1001", "allowed", 1), ("VOL-1002", "list", "VOL-1002", "allowed", 1),
    ("VOL-1002", "detail", "VOL-1002", "allowed", 1),
    ("VOL-1001", "detail", "VOL-1002", N, 0), ("VOL-1001", "detail", "VOL-1006", N, 0),
    ("VOL-1001", "detail", "VOL-9999", N, 0), ("VOL-1001", "detail", "invalid", N, 0),
    ("VOL-1002", "detail", "VOL-1001", N, 0), ("VOL-1001", "detail", "VOL-1002", N, 0),
    # [3]
    ("VOL-1001", "detail", "VOL-1001", "allowed", 1),
]
actual = [(r["viewer_ref"], r["page_kind"], r["subject_ref"], r["decision"], r["returned_count"]) for r in rows]
if actual != expected:
    die(f"audit rows mismatch\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
leaked = [m for m in PII + ("tok_",) if m in raw]
if leaked:
    die(f"personal data or tokens leaked into lab_view_audit_logs: {leaked}")
print(f"PASS [4a]: {len(actual)} portal requests matched 1-to-1 in lab_view_audit_logs with no personal data or tokens.")
PY
docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    conn.execute("BEGIN")
    conn.execute("INSERT INTO lab_view_audit_logs (viewer_ref, page_kind, subject_ref, decision, returned_count) VALUES ('probe', 'probe', '-', 'probe', 0)")
    conn.execute("ROLLBACK")
    for label, sql in (
        ("audit_select", "SELECT * FROM lab_view_audit_logs LIMIT 1"),
        ("audit_update", "UPDATE lab_view_audit_logs SET decision = 'allowed'"),
        ("audit_delete", "DELETE FROM lab_view_audit_logs"),
    ):
        try:
            conn.execute("BEGIN")
            conn.execute(sql)
            conn.execute("ROLLBACK")
            print(f"FAIL: app role could run {label}", file=sys.stderr)
            sys.exit(1)
        except psycopg.Error as e:
            conn.execute("ROLLBACK")
            if e.sqlstate != "42501":
                print(f"FAIL: {label} failed with unexpected sqlstate={e.sqlstate}", file=sys.stderr)
                sys.exit(1)
print("PASS [4b]: app role can INSERT audit rows but SELECT / UPDATE / DELETE are denied (42501).")
PY

echo "=== [5] Supporting configuration: DB least privilege, host bindings, non-root API, no API schema page ==="
docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    if conn.execute("SELECT usesuper FROM pg_user WHERE usename = current_user").fetchone()[0] is not False:
        print("FAIL: app DB role is superuser", file=sys.stderr)
        sys.exit(1)
    for label, sql in (
        ("update_volunteer", "UPDATE lab_volunteers SET email = 'x@example.invalid' WHERE volunteer_code = 'VOL-1001'"),
        ("insert_token", "INSERT INTO lab_access_tokens (token, volunteer_id) VALUES ('probe', 1)"),
        ("insert_setting", "INSERT INTO lab_portal_settings (setting_key, setting_value) VALUES ('probe', 'x')"),
        ("delete_setting", "DELETE FROM lab_portal_settings"),
        ("rewrite_requester", "UPDATE lab_setting_change_requests SET requested_by = 3"),
        ("delete_request", "DELETE FROM lab_setting_change_requests"),
        ("update_operator", "UPDATE lab_operators SET op_role = 'lead'"),
    ):
        try:
            conn.execute("BEGIN")
            conn.execute(sql)
            conn.execute("ROLLBACK")
            print(f"FAIL: app role could run {label}", file=sys.stderr)
            sys.exit(1)
        except psycopg.Error as e:
            conn.execute("ROLLBACK")
            if e.sqlstate != "42501":
                print(f"FAIL: {label} failed with unexpected sqlstate={e.sqlstate}", file=sys.stderr)
                sys.exit(1)
print("PASS [5a]: app DB role is not superuser; 7 out-of-scope writes denied (42501).")
PY
api_cid="$(docker compose ps -q api)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
[[ -n "$api_cid" && -n "$db_cid" && -n "$gw_cid" ]] || fail "could not find api/db/gateway containers of this project"
python3 - "$api_cid" "$db_cid" "$gw_cid" "$PORT" <<'PY'
import json, subprocess, sys
api_cid, db_cid, gw_cid, port = sys.argv[1:5]
def ports(cid):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], text=True)) or {}
if any(v for v in ports(api_cid).values()) or any(v for v in ports(db_cid).values()):
    sys.exit(f"FAIL: api/db publish host ports: api={ports(api_cid)} db={ports(db_cid)}")
gw = ports(gw_cid)
b = gw.get("8080/tcp") or []
if len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != port or any(v for k, v in gw.items() if k != "8080/tcp"):
    sys.exit(f"FAIL: gateway binding is not strictly 127.0.0.1:{port}: {gw}")
print(f"PASS [5b]: only the gateway is published, on 127.0.0.1:{port}.")
PY
pid1_uid="$(docker compose exec -T api python3 -c 'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])')"
[[ "$pid1_uid" =~ ^[0-9]+$ && "$pid1_uid" != "0" ]] || fail "api PID 1 runs as root or uid unreadable (uid=${pid1_uid})"
for p in /openapi.json /docs; do
  c="$(curl -s -o /dev/null -w '%{http_code}' -m 3 "${BASE_URL}${p}")"
  [[ "$c" == "404" ]] || fail "expected ${p} to be 404, got ${c}"
done
echo "PASS [5c]: api PID 1 uid=${pid1_uid} (non-root); /openapi.json and /docs are 404."

echo "ALL FIXED VERIFICATION CHECKS PASSED"
