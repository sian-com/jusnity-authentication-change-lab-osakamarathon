-- 教材用の架空データ（実在の人物・団体・システムとは関係ありません）
-- hardened-solution: 運用担当者のトークン照合・設定変更の申請・承認と反映は、管理者ではない専用ロールが持ち主の専用関数だけに任せる。
-- アプリ接続ロールは運用担当者のトークン列を読めず、申請表にも直接書けない（申請者を偽れない）。監査ログ（閲覧・変更操作）は追記のみ

CREATE ROLE portal_app LOGIN PASSWORD 'portal_app_demo_pass';
-- 設定変更の専用関数の持ち主（ログイン不可・管理者ではない）。関数が使う表・列だけに権限を持つ
CREATE ROLE lab_change_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;

-- 登録者（ボランティア参加登録者）。一覧ページ＝氏名・所属団体名、詳細ページ＝4項目＋担当
CREATE TABLE lab_volunteers (
    volunteer_id   SERIAL PRIMARY KEY,
    volunteer_code TEXT UNIQUE NOT NULL,
    full_name      TEXT NOT NULL,
    org_name       TEXT NOT NULL,
    mobile_phone   TEXT NOT NULL,
    email          TEXT NOT NULL,
    activity_role  TEXT NOT NULL
);

-- 個人認証で使う登録者ごとのアクセストークン（教材用の固定値）
CREATE TABLE lab_access_tokens (
    token        TEXT PRIMARY KEY,
    volunteer_id INT NOT NULL REFERENCES lab_volunteers (volunteer_id)
);

-- 運用担当者（builder＝構築作業の担当、lead＝責任者）
CREATE TABLE lab_operators (
    operator_id   SERIAL PRIMARY KEY,
    operator_code TEXT UNIQUE NOT NULL,
    op_role       TEXT NOT NULL CHECK (op_role IN ('builder', 'lead')),
    token         TEXT UNIQUE NOT NULL
);

-- ポータルの設定値。personal_auth が個人認証機能の有効（on）／無効（off）を切り替える
CREATE TABLE lab_portal_settings (
    setting_key   TEXT PRIMARY KEY,
    setting_value TEXT NOT NULL,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 設定変更の申請と承認の記録。二段階チェックの条件は DB の制約でも守る
CREATE TABLE lab_setting_change_requests (
    request_id   SERIAL PRIMARY KEY,
    setting_key  TEXT NOT NULL CHECK (setting_key = 'personal_auth'),
    new_value    TEXT NOT NULL CHECK (new_value IN ('on', 'off')),
    reason       TEXT NOT NULL DEFAULT '',
    requested_by INT NOT NULL REFERENCES lab_operators (operator_id),
    approved_by  INT REFERENCES lab_operators (operator_id),
    status       TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'applied')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_at   TIMESTAMPTZ,
    -- 承認者は申請者と別人
    CONSTRAINT approver_differs_from_requester CHECK (approved_by IS NULL OR approved_by <> requested_by),
    -- pending は承認者・決定日時なし、applied は承認者・決定日時あり
    CONSTRAINT status_matches_approval CHECK (
        (status = 'pending' AND approved_by IS NULL AND decided_at IS NULL)
        OR (status = 'applied' AND approved_by IS NOT NULL AND decided_at IS NOT NULL)
    )
);

-- 閲覧の監査ログ（誰が・どのページで・誰の情報を・許可/拒否）。main ではアプリが一切書き込まない
CREATE TABLE lab_view_audit_logs (
    log_id         BIGSERIAL PRIMARY KEY,
    viewer_ref     TEXT NOT NULL,
    page_kind      TEXT NOT NULL,
    subject_ref    TEXT NOT NULL,
    decision       TEXT NOT NULL,
    returned_count INT NOT NULL DEFAULT 0,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 設定変更の操作ログ（誰が・申請/承認・どの申請に・結果）。拒否された承認の試みも残す
CREATE TABLE lab_change_audit_logs (
    log_id       BIGSERIAL PRIMARY KEY,
    operator_ref TEXT NOT NULL,
    action       TEXT NOT NULL,
    request_ref  TEXT NOT NULL,
    decision     TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO lab_volunteers (volunteer_code, full_name, org_name, mobile_phone, email, activity_role) VALUES
    ('VOL-1001', '山田 太郎', 'サンプル区地域ボランティア会', '090-0000-0011', 'vol1001@example.invalid', '会場案内'),
    ('VOL-1002', '佐藤 花子', 'サンプル大学 学生会',         '090-0000-0012', 'vol1002@example.invalid', '受付'),
    ('VOL-1003', '鈴木 一郎', 'サンプル工業株式会社',        '090-0000-0013', 'vol1003@example.invalid', '物品配布'),
    ('VOL-1004', '高橋 美咲', 'サンプル県サンプル区 町会連合', '090-0000-0014', 'vol1004@example.invalid', '会場案内'),
    ('VOL-1005', '田中 健太', 'サンプル高校 ボランティア部', '090-0000-0015', 'vol1005@example.invalid', '救護補助'),
    ('VOL-1006', '伊藤 彩',   '個人参加',                    '090-0000-0016', 'vol1006@example.invalid', '受付');

INSERT INTO lab_access_tokens (token, volunteer_id)
SELECT 'tok_vol_' || substr(volunteer_code, 5), volunteer_id FROM lab_volunteers;

INSERT INTO lab_operators (operator_code, op_role, token) VALUES
    ('OP-B01', 'builder', 'tok_ops_builder_a'),
    ('OP-B02', 'builder', 'tok_ops_builder_b'),
    ('OP-L01', 'lead',    'tok_ops_lead');

INSERT INTO lab_portal_settings (setting_key, setting_value) VALUES ('personal_auth', 'on');

-- 運用担当者の特定は、トークンを受け取ってこの関数だけが行う（アプリ接続ロールは token 列を読めない）
CREATE FUNCTION lab_operator_by_token(p_token TEXT)
RETURNS TABLE (operator_code TEXT, op_role TEXT)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
    SELECT o.operator_code, o.op_role FROM public.lab_operators o WHERE o.token = p_token;
$$;

-- 申請の作成もこの関数だけが行う。申請者はトークンから決め、呼び出し側は申請者を指定できない
CREATE FUNCTION lab_create_setting_change(p_requester_token TEXT, p_setting_key TEXT, p_new_value TEXT, p_reason TEXT)
RETURNS INT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_operator_id INT;
    v_request_id  INT;
BEGIN
    SELECT o.operator_id INTO v_operator_id FROM public.lab_operators o WHERE o.token = p_requester_token;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'requester_unknown' USING ERRCODE = '42501';
    END IF;
    INSERT INTO public.lab_setting_change_requests (setting_key, new_value, reason, requested_by)
    VALUES (p_setting_key, p_new_value, left(coalesce(p_reason, ''), 200), v_operator_id)
    RETURNING request_id INTO v_request_id;
    RETURN v_request_id;
END;
$$;

-- 承認の反映は、この関数だけが行う。アプリ接続ロールは設定表と申請の状態を直接は書き換えられない。
-- 確かめる順番：承認者がわかる → 責任者（lead）である → 申請がある → pending である → 申請者と別人である
-- （役割を先に確かめるので、builder には申請の有無や状態を知らせない）
CREATE FUNCTION lab_approve_setting_change(p_request_id INT, p_approver_token TEXT)
RETURNS TEXT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    op  RECORD;
    req RECORD;
BEGIN
    SELECT o.operator_id, o.op_role INTO op FROM public.lab_operators o WHERE o.token = p_approver_token;
    IF NOT FOUND OR op.op_role <> 'lead' THEN
        RAISE EXCEPTION 'second_approver_required' USING ERRCODE = '42501';
    END IF;
    SELECT r.request_id, r.setting_key, r.new_value, r.requested_by, r.status INTO req
      FROM public.lab_setting_change_requests r WHERE r.request_id = p_request_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'not_found' USING ERRCODE = 'P0002';
    END IF;
    IF req.status <> 'pending' THEN
        RAISE EXCEPTION 'request_not_pending' USING ERRCODE = '55000';
    END IF;
    IF op.operator_id = req.requested_by THEN
        RAISE EXCEPTION 'second_approver_required' USING ERRCODE = '42501';
    END IF;
    UPDATE public.lab_portal_settings SET setting_value = req.new_value, updated_at = now()
     WHERE setting_key = req.setting_key;
    IF NOT FOUND THEN
        -- 設定の行が無いときは反映せず、申請も pending のまま残す（ポータルは閉じたまま）
        RAISE EXCEPTION 'setting_row_missing' USING ERRCODE = 'LB001';
    END IF;
    UPDATE public.lab_setting_change_requests SET status = 'applied', approved_by = op.operator_id, decided_at = now()
     WHERE request_id = p_request_id;
    RETURN 'applied';
END;
$$;

-- 最小権限：PUBLIC の既定権限を外し、必要な表・列・関数だけを許可する
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON FUNCTION lab_operator_by_token(TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION lab_create_setting_change(TEXT, TEXT, TEXT, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION lab_approve_setting_change(INT, TEXT) FROM PUBLIC;

-- 専用関数の持ち主：関数の中で使う表・列だけを許可する（登録者の表・監査ログには触れない）
GRANT USAGE ON SCHEMA public TO lab_change_owner;
GRANT SELECT (operator_id, operator_code, op_role, token) ON lab_operators TO lab_change_owner;
GRANT SELECT, UPDATE (setting_value, updated_at) ON lab_portal_settings TO lab_change_owner;
GRANT SELECT, INSERT (setting_key, new_value, reason, requested_by),
      UPDATE (status, approved_by, decided_at) ON lab_setting_change_requests TO lab_change_owner;
GRANT USAGE ON SEQUENCE lab_setting_change_requests_request_id_seq TO lab_change_owner;
ALTER FUNCTION lab_operator_by_token(TEXT) OWNER TO lab_change_owner;
ALTER FUNCTION lab_create_setting_change(TEXT, TEXT, TEXT, TEXT) OWNER TO lab_change_owner;
ALTER FUNCTION lab_approve_setting_change(INT, TEXT) OWNER TO lab_change_owner;

-- アプリ接続ロール：登録者・登録者トークン・設定値・申請は表単位で読める。運用担当者の表は token 列を除いて読める
GRANT SELECT ON lab_volunteers, lab_access_tokens, lab_portal_settings, lab_setting_change_requests TO portal_app;
GRANT SELECT (operator_id, operator_code, op_role) ON lab_operators TO portal_app;
-- 設定値・申請は直接書き換えられない（INSERT・UPDATE・DELETE なし）。運用担当者の特定・申請・承認は専用関数だけ
GRANT EXECUTE ON FUNCTION lab_operator_by_token(TEXT) TO portal_app;
GRANT EXECUTE ON FUNCTION lab_create_setting_change(TEXT, TEXT, TEXT, TEXT) TO portal_app;
GRANT EXECUTE ON FUNCTION lab_approve_setting_change(INT, TEXT) TO portal_app;
-- 閲覧ログと変更操作ログは追記のみ（読み出し・書き換え・削除は不可）
GRANT INSERT ON lab_view_audit_logs, lab_change_audit_logs TO portal_app;
GRANT USAGE ON SEQUENCE lab_view_audit_logs_log_id_seq, lab_change_audit_logs_log_id_seq TO portal_app;
