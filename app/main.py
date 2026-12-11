"""教材用ボランティア登録情報ポータル（vulnerable-main）。

架空データだけを扱う学習用アプリです。実在のシステムの再現ではありません。
意図的に次の弱点を含みます。
  1. 個人認証の設定値（personal_auth）が 'on' 以外だと、認証を丸ごと飛ばす（fail-open）
  2. 詳細ページでログイン者とページの持ち主が同じかを確かめない（所有者チェックなし）
  3. 認証設定の変更が、申請した1人の操作だけで即時に反映される（二段階チェックなし）
  4. 誰が誰の情報を見たかを閲覧ログに残さない
"""
import os
from typing import Optional

import psycopg
from fastapi import FastAPI, Header
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row
from pydantic import BaseModel

SERVICE = "jusnity-volunteer-portal-lab"
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]

app = FastAPI(title="Demo Volunteer Portal Lab")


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


def personal_auth_enabled(conn) -> bool:
    row = conn.execute(
        "SELECT setting_value FROM lab_portal_settings WHERE setting_key = 'personal_auth'"
    ).fetchone()
    # 脆弱：値が 'on' のときだけ認証する。'off'・想定外の値・行の欠落はすべて「認証なし」で動く
    return bool(row) and row["setting_value"] == "on"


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
    """一覧ページ（氏名・所属団体名）。"""
    with db() as conn:
        if personal_auth_enabled(conn):
            me = current_volunteer(conn, authorization)
            if not me:
                return err(401, "authentication_required")
            rows = [me]
        else:
            # 脆弱：認証が無効だと、ログインしていない人にも全登録者を返す
            rows = conn.execute(
                "SELECT volunteer_code, full_name, org_name FROM lab_volunteers ORDER BY volunteer_code"
            ).fetchall()
    items = [{"volunteer_code": r["volunteer_code"], "full_name": r["full_name"], "org_name": r["org_name"]} for r in rows]
    return {"count": len(items), "items": items}


@app.get("/portal/api/volunteers/{volunteer_code}")
def detail_page(volunteer_code: str, authorization: Optional[str] = Header(default=None)):
    """詳細ページ（氏名・所属団体名・携帯電話番号・メールアドレス・担当）。"""
    with db() as conn:
        if personal_auth_enabled(conn):
            me = current_volunteer(conn, authorization)
            if not me:
                return err(401, "authentication_required")
        # 脆弱：ログイン者（me）と volunteer_code の持ち主が同じかを確かめていない
        row = conn.execute(
            "SELECT volunteer_code, full_name, org_name, mobile_phone, email, activity_role "
            "FROM lab_volunteers WHERE volunteer_code = %s",
            (volunteer_code,),
        ).fetchone()
    if not row:
        return err(404, "not_found")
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
    if body.new_value not in ALLOWED_SETTINGS.get(body.setting_key, set()):
        return err(400, "invalid_setting")
    with db() as conn:
        op = current_operator(conn, authorization)
        if not op:
            return err(401, "authentication_required")
        with conn.transaction():
            # 脆弱：申請と同時に本番の設定へ反映する（責任者の承認を待たない）
            rid = conn.execute(
                "INSERT INTO lab_setting_change_requests (setting_key, new_value, reason, requested_by, status, decided_at) "
                "VALUES (%s, %s, %s, %s, 'applied', now()) RETURNING request_id",
                (body.setting_key, body.new_value, body.reason[:200], op["operator_id"]),
            ).fetchone()["request_id"]
            conn.execute(
                "UPDATE lab_portal_settings SET setting_value = %s, updated_at = now() WHERE setting_key = %s",
                (body.new_value, body.setting_key),
            )
    return JSONResponse(status_code=201, content={"request_id": rid, "status": "applied"})


@app.post("/ops/settings/requests/{request_id}/approve")
def approve_change_request(request_id: int, authorization: Optional[str] = Header(default=None)):
    with db() as conn:
        op = current_operator(conn, authorization)
        if not op:
            return err(401, "authentication_required")
        with conn.transaction():
            req = conn.execute(
                "SELECT request_id, setting_key, new_value FROM lab_setting_change_requests WHERE request_id = %s",
                (request_id,),
            ).fetchone()
            if not req:
                return err(404, "not_found")
            # 脆弱：承認者の役割・申請者と別人か・申請の状態を確かめない
            conn.execute(
                "UPDATE lab_setting_change_requests SET status = 'applied', approved_by = %s, decided_at = now() "
                "WHERE request_id = %s",
                (op["operator_id"], request_id),
            )
            conn.execute(
                "UPDATE lab_portal_settings SET setting_value = %s, updated_at = now() WHERE setting_key = %s",
                (req["new_value"], req["setting_key"]),
            )
    return {"request_id": request_id, "status": "applied"}
