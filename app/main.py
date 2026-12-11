"""教材用ボランティア登録情報ポータル（hardened-solution）。

架空データだけを扱う学習用アプリです。実在のシステムの再現ではありません。
vulnerable-main の4つの弱点を次のように直しています。
  層1 認証：設定値にかかわらず常にトークンを要求し、設定が 'on' 以外なら個人情報を返さず閉じる（fail-closed）
  層2 認可：詳細・一覧ともログイン者本人の情報だけを返す
  層3 変更管理：設定変更は申請者と別の責任者（lead）が承認するまで反映しない
  層4 閲覧ログ：許可・拒否のすべてを、個人情報とトークンを含めずに記録する
"""
import os
import re
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row
from pydantic import BaseModel

SERVICE = "jusnity-volunteer-portal-lab"
VARIANT = "hardened-solution"
DATABASE_URL = os.environ["DATABASE_URL"]
CODE_RE = re.compile(r"^VOL-\d{4}$")

app = FastAPI(title="Demo Volunteer Portal Lab", docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def no_store(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


def db():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True)


def bearer(authorization: Optional[str]) -> Optional[str]:
    if authorization and authorization.startswith("Bearer "):
        tok = authorization[len("Bearer "):].strip()
        return tok or None
    return None


def current_volunteer(conn, authorization: Optional[str]):
    tok = bearer(authorization)
    if not tok:
        return None
    return conn.execute(
        "SELECT v.volunteer_id, v.volunteer_code, v.full_name, v.org_name "
        "FROM lab_access_tokens t JOIN lab_volunteers v USING (volunteer_id) WHERE t.token = %s",
        (tok,),
    ).fetchone()


def current_operator(conn, authorization: Optional[str]):
    tok = bearer(authorization)
    if not tok:
        return None
    return conn.execute(
        "SELECT operator_id, operator_code, op_role FROM lab_operators WHERE token = %s", (tok,)
    ).fetchone()


def portal_open(conn) -> bool:
    """層1：設定値が厳密に 'on' のときだけ開く。'off'・想定外の値・行の欠落はすべて閉じる側に倒す。"""
    row = conn.execute(
        "SELECT setting_value FROM lab_portal_settings WHERE setting_key = 'personal_auth'"
    ).fetchone()
    return bool(row) and row["setting_value"] == "on"


def audit(conn, viewer_ref: str, page_kind: str, subject_ref: str, decision: str, returned_count: int) -> None:
    """層4：閲覧ログ。氏名・電話・メール・トークンは書かず、登録者コードと判定だけを残す。"""
    conn.execute(
        "INSERT INTO lab_view_audit_logs (viewer_ref, page_kind, subject_ref, decision, returned_count) "
        "VALUES (%s, %s, %s, %s, %s)",
        (viewer_ref, page_kind, subject_ref, decision, returned_count),
    )


def err(status: int, detail: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"detail": detail})


@app.get("/ready")
def ready():
    with db() as conn:
        n = conn.execute("SELECT count(*) AS n FROM lab_volunteers").fetchone()["n"]
    return {"service": SERVICE, "variant": VARIANT, "volunteers_seeded": n}


# --- 登録者向けページ（専用URL /portal/ 配下） ---------------------------------

@app.get("/portal/api/volunteers")
def list_page(authorization: Optional[str] = Header(default=None)):
    """一覧ページ（氏名・所属団体名）。本人の1件だけを返す。"""
    with db() as conn:
        me = current_volunteer(conn, authorization)
        if not me:
            audit(conn, "anonymous", "list", "-", "denied_unauthenticated", 0)
            return err(401, "authentication_required")
        if not portal_open(conn):
            audit(conn, me["volunteer_code"], "list", "-", "denied_portal_closed", 0)
            return err(503, "portal_closed_fail_safe")
        audit(conn, me["volunteer_code"], "list", me["volunteer_code"], "allowed", 1)
    item = {"volunteer_code": me["volunteer_code"], "full_name": me["full_name"], "org_name": me["org_name"]}
    return {"count": 1, "items": [item]}


@app.get("/portal/api/volunteers/{volunteer_code}")
def detail_page(volunteer_code: str, authorization: Optional[str] = Header(default=None)):
    """詳細ページ（氏名・所属団体名・携帯電話番号・メールアドレス・担当）。本人のページだけを返す。"""
    subject = volunteer_code if CODE_RE.fullmatch(volunteer_code) else "invalid"
    with db() as conn:
        me = current_volunteer(conn, authorization)
        if not me:
            audit(conn, "anonymous", "detail", subject, "denied_unauthenticated", 0)
            return err(401, "authentication_required")
        if not portal_open(conn):
            audit(conn, me["volunteer_code"], "detail", subject, "denied_portal_closed", 0)
            return err(503, "portal_closed_fail_safe")
        if volunteer_code != me["volunteer_code"]:
            # 層2：他人・存在しないコードは区別せず同じ 404 で返す（登録の有無を推測させない）
            audit(conn, me["volunteer_code"], "detail", subject, "denied_not_owner", 0)
            return err(404, "not_found")
        row = conn.execute(
            "SELECT volunteer_code, full_name, org_name, mobile_phone, email, activity_role "
            "FROM lab_volunteers WHERE volunteer_id = %s",
            (me["volunteer_id"],),
        ).fetchone()
        audit(conn, me["volunteer_code"], "detail", me["volunteer_code"], "allowed", 1)
    return {"volunteer": dict(row)}


# --- 運用担当者向け：設定変更の申請と承認 ------------------------------------

ALLOWED_SETTINGS = {"personal_auth": {"on", "off"}}


class ChangeRequestIn(BaseModel):
    setting_key: str
    new_value: str
    reason: str = ""


@app.get("/ops/settings")
def ops_settings(authorization: Optional[str] = Header(default=None)):
    with db() as conn:
        if not current_operator(conn, authorization):
            return err(401, "authentication_required")
        rows = conn.execute(
            "SELECT setting_key, setting_value FROM lab_portal_settings ORDER BY setting_key"
        ).fetchall()
    return {"settings": {r["setting_key"]: r["setting_value"] for r in rows}}


@app.post("/ops/settings/requests")
def create_change_request(body: ChangeRequestIn, authorization: Optional[str] = Header(default=None)):
    with db() as conn:
        op = current_operator(conn, authorization)
        if not op:
            return err(401, "authentication_required")
        if body.new_value not in ALLOWED_SETTINGS.get(body.setting_key, set()):
            return err(400, "invalid_setting")
        # 層3：申請は記録するだけ。本番の設定には、別の責任者が承認するまで反映しない
        rid = conn.execute(
            "INSERT INTO lab_setting_change_requests (setting_key, new_value, reason, requested_by, status) "
            "VALUES (%s, %s, %s, %s, 'pending') RETURNING request_id",
            (body.setting_key, body.new_value, body.reason[:200], op["operator_id"]),
        ).fetchone()["request_id"]
    return JSONResponse(status_code=202, content={"request_id": rid, "status": "pending"})


@app.post("/ops/settings/requests/{request_id}/approve")
def approve_change_request(request_id: int, authorization: Optional[str] = Header(default=None)):
    with db() as conn:
        op = current_operator(conn, authorization)
        if not op:
            return err(401, "authentication_required")
        with conn.transaction():
            req = conn.execute(
                "SELECT request_id, setting_key, new_value, requested_by, status "
                "FROM lab_setting_change_requests WHERE request_id = %s FOR UPDATE",
                (request_id,),
            ).fetchone()
            if not req:
                return err(404, "not_found")
            if req["status"] != "pending":
                return err(409, "request_not_pending")
            # 層3：承認できるのは責任者（lead）で、かつ申請者本人ではない人だけ（二段階チェック）
            if op["op_role"] != "lead" or op["operator_id"] == req["requested_by"]:
                return err(403, "second_approver_required")
            if req["new_value"] not in ALLOWED_SETTINGS.get(req["setting_key"], set()):
                return err(400, "invalid_setting")
            updated = conn.execute(
                "UPDATE lab_portal_settings SET setting_value = %s, updated_at = now() WHERE setting_key = %s",
                (req["new_value"], req["setting_key"]),
            ).rowcount
            if updated != 1:
                raise RuntimeError("setting row missing")
            conn.execute(
                "UPDATE lab_setting_change_requests SET status = 'applied', approved_by = %s, decided_at = now() "
                "WHERE request_id = %s",
                (op["operator_id"], request_id),
            )
    return {"request_id": request_id, "status": "applied"}
