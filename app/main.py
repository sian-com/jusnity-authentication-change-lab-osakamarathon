"""教材用ボランティア登録情報ポータル（hardened-solution）。

架空データだけを扱う学習用アプリです。実在のシステムの再現ではありません。
vulnerable-main の4つの弱点を次のように直しています。
  層1 認証：設定値にかかわらず常にトークンを要求し、設定が 'on' 以外なら個人情報を返さず閉じる（fail-closed）
  層2 認可：詳細・一覧ともログイン者本人の情報だけを返す
  層3 変更管理：設定変更は申請者と別の責任者（lead）が承認するまで反映しない
              （運用担当者の特定・申請の作成・承認と反映は DB の専用関数だけが行い、アプリは申請者を指定できない）
  層4 閲覧ログ：許可・拒否のすべてを、個人情報とトークンを含めずに記録する
              （設定変更の申請・承認の試みも、本文の不備や想定外のエラーを含めて別の表に記録する）
"""
import os
import re
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, Request
from fastapi.exceptions import RequestValidationError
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
    """運用担当者の特定は DB の専用関数に任せる（アプリ接続ロールは運用担当者のトークン列を読めない）。"""
    tok = bearer(authorization)
    if not tok:
        return None
    return conn.execute("SELECT operator_code, op_role FROM lab_operator_by_token(%s)", (tok,)).fetchone()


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


def change_audit(conn, operator_ref: str, action: str, request_ref: str, decision: str) -> None:
    """設定変更の操作ログ。運用担当者コードと結果だけを残す（トークンは書かない）。"""
    conn.execute(
        "INSERT INTO lab_change_audit_logs (operator_ref, action, request_ref, decision) VALUES (%s, %s, %s, %s)",
        (operator_ref, action, request_ref, decision),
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


CHANGE_PATH_RE = re.compile(r"^/ops/settings/requests(?:/([^/]+)/approve)?/?$")


@app.exception_handler(RequestValidationError)
async def invalid_request(request: Request, exc: RequestValidationError):
    """本文や申請番号の形の不備（422）も、設定変更の操作なら変更操作ログに残す。"""
    m = CHANGE_PATH_RE.match(request.url.path)
    if m and request.method == "POST":
        action = "approve" if m.group(1) is not None else "create"
        ref = (m.group(1) or "-")[:40]
        with db() as conn:
            op = current_operator(conn, request.headers.get("authorization"))
            change_audit(conn, op["operator_code"] if op else "anonymous", action, ref, "denied_invalid_request")
    return err(422, "invalid_request")


@app.post("/ops/settings/requests")
def create_change_request(body: ChangeRequestIn, authorization: Optional[str] = Header(default=None)):
    with db() as conn:
        op = current_operator(conn, authorization)
        if not op:
            change_audit(conn, "anonymous", "create", "-", "denied_unauthenticated")
            return err(401, "authentication_required")
        if body.new_value not in ALLOWED_SETTINGS.get(body.setting_key, set()):
            change_audit(conn, op["operator_code"], "create", "-", "denied_invalid_setting")
            return err(400, "invalid_setting")
        # 層3：申請は記録するだけ（状態は DB の既定値 pending）。本番の設定には、別の責任者が承認するまで反映しない。
        # 申請者は DB の専用関数がトークンから決める（アプリは申請者を指定できない）
        try:
            rid = conn.execute(
                "SELECT lab_create_setting_change(%s, %s, %s, %s) AS request_id",
                (bearer(authorization), body.setting_key, body.new_value, body.reason[:200]),
            ).fetchone()["request_id"]
        except psycopg.Error:
            change_audit(conn, op["operator_code"], "create", "-", "denied_error")
            return err(500, "internal_error")
        change_audit(conn, op["operator_code"], "create", str(rid), "pending")
    return JSONResponse(status_code=202, content={"request_id": rid, "status": "pending"})


# 承認関数が返す SQLSTATE と、API の応答の対応
APPROVE_ERRORS = {
    "42501": (403, "second_approver_required"),
    "P0002": (404, "not_found"),
    "55000": (409, "request_not_pending"),
    "LB001": (409, "setting_row_missing"),
}


@app.post("/ops/settings/requests/{request_id}/approve")
def approve_change_request(request_id: int, authorization: Optional[str] = Header(default=None)):
    with db() as conn:
        op = current_operator(conn, authorization)
        if not op:
            change_audit(conn, "anonymous", "approve", str(request_id), "denied_unauthenticated")
            return err(401, "authentication_required")
        # 層3：承認の条件（lead であること・pending であること・申請者本人でないこと）と反映は、
        # DB の専用関数（SECURITY DEFINER。持ち主は管理者ではない専用ロール）が1つのトランザクションで確かめて行う
        try:
            conn.execute("SELECT lab_approve_setting_change(%s, %s) AS result", (request_id, bearer(authorization)))
        except psycopg.Error as e:
            if e.sqlstate not in APPROVE_ERRORS:
                # 想定外のエラーも、反映されなかった承認の試みとして記録する
                change_audit(conn, op["operator_code"], "approve", str(request_id), "denied_error")
                return err(500, "internal_error")
            status, detail = APPROVE_ERRORS[e.sqlstate]
            change_audit(conn, op["operator_code"], "approve", str(request_id), f"denied_{detail}")
            return err(status, detail)
        change_audit(conn, op["operator_code"], "approve", str(request_id), "applied")
    return {"request_id": request_id, "status": "applied"}
