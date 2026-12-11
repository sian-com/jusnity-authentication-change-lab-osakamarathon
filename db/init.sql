-- 教材用の架空データ（実在の人物・団体・システムとは関係ありません）
-- hardened-solution: アプリ接続ロールの権限を必要な表・列だけに絞り、監査ログは追記のみにしている

CREATE ROLE portal_app LOGIN PASSWORD 'portal_app_demo_pass';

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

-- 設定変更の申請と承認の記録
CREATE TABLE lab_setting_change_requests (
    request_id   SERIAL PRIMARY KEY,
    setting_key  TEXT NOT NULL,
    new_value    TEXT NOT NULL,
    reason       TEXT NOT NULL DEFAULT '',
    requested_by INT NOT NULL REFERENCES lab_operators (operator_id),
    approved_by  INT REFERENCES lab_operators (operator_id),
    status       TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_at   TIMESTAMPTZ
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

INSERT INTO lab_volunteers (volunteer_code, full_name, org_name, mobile_phone, email, activity_role) VALUES
    ('VOL-1001', '山田 太郎', 'サンプル区地域ボランティア会', '090-0000-0011', 'vol1001@example.invalid', '会場案内'),
    ('VOL-1002', '佐藤 花子', 'サンプル大学 学生会',         '090-0000-0012', 'vol1002@example.invalid', '受付'),
    ('VOL-1003', '鈴木 一郎', 'サンプル工業株式会社',        '090-0000-0013', 'vol1003@example.invalid', '物品配布'),
    ('VOL-1004', '高橋 美咲', '東京都サンプル区 町会連合',   '090-0000-0014', 'vol1004@example.invalid', '会場案内'),
    ('VOL-1005', '田中 健太', 'サンプル高校 ボランティア部', '090-0000-0015', 'vol1005@example.invalid', '救護補助'),
    ('VOL-1006', '伊藤 彩',   '個人参加',                    '090-0000-0016', 'vol1006@example.invalid', '受付');

INSERT INTO lab_access_tokens (token, volunteer_id)
SELECT 'tok_vol_' || substr(volunteer_code, 5), volunteer_id FROM lab_volunteers;

INSERT INTO lab_operators (operator_code, op_role, token) VALUES
    ('OP-B01', 'builder', 'tok_ops_builder_a'),
    ('OP-B02', 'builder', 'tok_ops_builder_b'),
    ('OP-L01', 'lead',    'tok_ops_lead');

INSERT INTO lab_portal_settings (setting_key, setting_value) VALUES ('personal_auth', 'on');

-- 最小権限：PUBLIC の既定権限を外し、アプリに要る表・列だけを許可する
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

GRANT SELECT ON lab_volunteers, lab_access_tokens, lab_operators, lab_portal_settings TO portal_app;
-- 設定値はアプリから承認済みの変更を反映するときだけ更新する（行の追加・削除は不可）
GRANT UPDATE (setting_value, updated_at) ON lab_portal_settings TO portal_app;
-- 申請は追加と状態の更新だけ（申請者・変更内容の書き換えや削除は不可）
GRANT SELECT, INSERT ON lab_setting_change_requests TO portal_app;
GRANT UPDATE (status, approved_by, decided_at) ON lab_setting_change_requests TO portal_app;
GRANT USAGE ON SEQUENCE lab_setting_change_requests_request_id_seq TO portal_app;
-- 閲覧ログは追記のみ（読み出し・書き換え・削除は不可）
GRANT INSERT ON lab_view_audit_logs TO portal_app;
GRANT USAGE ON SEQUENCE lab_view_audit_logs_log_id_seq TO portal_app;
