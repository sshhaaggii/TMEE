-- =====================================================================
-- TMEEE Secure Chat Application: PostgreSQL / Supabase Database Schema
-- Compatible with both Supabase PostgreSQL and Render / Standard PostgreSQL
-- =====================================================================

-- ── 1. USERS TABLE ───────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS users (
    id                SERIAL PRIMARY KEY,
    username          VARCHAR(50)  NOT NULL UNIQUE,
    email             VARCHAR(255) NOT NULL UNIQUE,
    password_hash     TEXT         NOT NULL,
    public_key        TEXT,
    email_verified    INTEGER      NOT NULL DEFAULT 1,
    email_verified_at TEXT         DEFAULT NULL,
    created_at        TEXT         NOT NULL DEFAULT (NOW()::TEXT),
    last_login        TEXT
);

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='users' AND column_name='email_verified') THEN
        ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 1;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='users' AND column_name='email_verified_at') THEN
        ALTER TABLE users ADD COLUMN email_verified_at TEXT DEFAULT NULL;
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_users_username ON users(LOWER(username));
CREATE INDEX IF NOT EXISTS idx_users_email    ON users(LOWER(email));

-- ── 1.1 EMAIL VERIFICATIONS TABLE ────────────────────────────────────
CREATE TABLE IF NOT EXISTS email_verifications (
    id         SERIAL PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    email      VARCHAR(255) NOT NULL,
    otp_hash   TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    attempts   INTEGER NOT NULL DEFAULT 0,
    used_at    TEXT DEFAULT NULL,
    created_at TEXT NOT NULL DEFAULT (NOW()::TEXT)
);

CREATE INDEX IF NOT EXISTS idx_email_verif_user ON email_verifications(user_id);
CREATE INDEX IF NOT EXISTS idx_email_verif_token ON email_verifications(token_hash);

-- ── 2. PUBLIC KEYS TABLE ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public_keys (
    id         SERIAL PRIMARY KEY,
    user_id    INTEGER     NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    public_key TEXT        NOT NULL,
    algorithm  VARCHAR(50) NOT NULL DEFAULT 'X25519',
    created_at TEXT        NOT NULL DEFAULT (NOW()::TEXT)
);

CREATE INDEX IF NOT EXISTS idx_public_keys_user ON public_keys(user_id);
CREATE INDEX IF NOT EXISTS idx_public_keys_created ON public_keys(created_at DESC);

-- ── 3. MESSAGES TABLE ────────────────────────────────────────────────
-- Integer flags (0/1) ensure 100% SQL parity with SQLite & E2EE metadata queries.
CREATE TABLE IF NOT EXISTS messages (
    id                 SERIAL PRIMARY KEY,
    sender_id          INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    receiver_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ciphertext         TEXT    NOT NULL DEFAULT '',
    nonce              TEXT    NOT NULL DEFAULT '',
    authentication_tag TEXT    NOT NULL DEFAULT '',
    encrypted_package  TEXT    NOT NULL DEFAULT '',
    created_at         TEXT    NOT NULL DEFAULT (NOW()::TEXT),
    delivered          INTEGER NOT NULL DEFAULT 0,
    is_deleted         INTEGER NOT NULL DEFAULT 0,
    is_edited          INTEGER NOT NULL DEFAULT 0,
    edited_at          TEXT    DEFAULT '',
    reply_to_id        INTEGER REFERENCES messages(id) ON DELETE SET NULL,
    is_pinned          INTEGER NOT NULL DEFAULT 0,
    message_type       VARCHAR(50) NOT NULL DEFAULT 'text',
    media_meta         TEXT    NOT NULL DEFAULT '',
    expires_at         TEXT    DEFAULT NULL,
    expiration_seconds INTEGER NOT NULL DEFAULT 0,
    is_view_once       INTEGER NOT NULL DEFAULT 0,
    is_vanish          INTEGER NOT NULL DEFAULT 0,
    viewed_at          TEXT    DEFAULT NULL
);

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='messages' AND column_name='recipient_id') THEN
        ALTER TABLE messages ADD COLUMN recipient_id INTEGER GENERATED ALWAYS AS (receiver_id) STORED;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='messages' AND column_name='tag') THEN
        ALTER TABLE messages ADD COLUMN tag TEXT GENERATED ALWAYS AS (authentication_tag) STORED;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='messages' AND column_name='expires_at') THEN
        ALTER TABLE messages ADD COLUMN expires_at TEXT DEFAULT NULL;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='messages' AND column_name='expiration_seconds') THEN
        ALTER TABLE messages ADD COLUMN expiration_seconds INTEGER NOT NULL DEFAULT 0;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='messages' AND column_name='is_view_once') THEN
        ALTER TABLE messages ADD COLUMN is_view_once INTEGER NOT NULL DEFAULT 0;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='messages' AND column_name='is_vanish') THEN
        ALTER TABLE messages ADD COLUMN is_vanish INTEGER NOT NULL DEFAULT 0;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='messages' AND column_name='viewed_at') THEN
        ALTER TABLE messages ADD COLUMN viewed_at TEXT DEFAULT NULL;
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_messages_pair ON messages(sender_id, receiver_id);
CREATE INDEX IF NOT EXISTS idx_messages_receiver ON messages(receiver_id);
CREATE INDEX IF NOT EXISTS idx_messages_created ON messages(created_at ASC);
CREATE INDEX IF NOT EXISTS idx_messages_deleted ON messages(is_deleted);
CREATE INDEX IF NOT EXISTS idx_messages_pinned ON messages(is_pinned);
CREATE INDEX IF NOT EXISTS idx_messages_expires_at ON messages(expires_at);

-- ── 3.1 MESSAGE REACTIONS TABLE ──────────────────────────────────────
CREATE TABLE IF NOT EXISTS message_reactions (
    id         SERIAL PRIMARY KEY,
    message_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    emoji      VARCHAR(20) NOT NULL,
    created_at TEXT NOT NULL DEFAULT (NOW()::TEXT),
    UNIQUE(message_id, user_id, emoji)
);

CREATE INDEX IF NOT EXISTS idx_reactions_msg ON message_reactions(message_id);

-- ── 4. USER PROFILES TABLE ───────────────────────────────────────────
CREATE TABLE IF NOT EXISTS user_profiles (
    id                  SERIAL PRIMARY KEY,
    user_id             INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    profile_picture_url TEXT,
    bio                 TEXT,
    online_status       VARCHAR(50) NOT NULL DEFAULT 'offline',
    updated_at          TEXT NOT NULL DEFAULT (NOW()::TEXT)
);

CREATE INDEX IF NOT EXISTS idx_user_profiles_user ON user_profiles(user_id);

-- ── 5. USER SESSIONS TABLE ───────────────────────────────────────────
CREATE TABLE IF NOT EXISTS user_sessions (
    id                 SERIAL PRIMARY KEY,
    user_id            INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_id         VARCHAR(255),
    session_created_at TEXT NOT NULL DEFAULT (NOW()::TEXT),
    last_active_at     TEXT NOT NULL DEFAULT (NOW()::TEXT)
);

CREATE INDEX IF NOT EXISTS idx_user_sessions_user ON user_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_user_sessions_active ON user_sessions(last_active_at DESC);

-- ── 6. MESSAGE STATUS TABLE ──────────────────────────────────────────
CREATE TABLE IF NOT EXISTS message_status (
    id           SERIAL PRIMARY KEY,
    message_id   INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    delivered_at TEXT,
    read_at      TEXT
);

CREATE INDEX IF NOT EXISTS idx_message_status_msg ON message_status(message_id);

-- ── 6.1 CALL HISTORY TABLE ───────────────────────────────────────────
CREATE TABLE IF NOT EXISTS call_history (
    id               SERIAL PRIMARY KEY,
    caller_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    callee_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    call_type        VARCHAR(20) NOT NULL DEFAULT 'voice',
    status           VARCHAR(20) NOT NULL DEFAULT 'completed',
    duration_seconds INTEGER DEFAULT 0,
    started_at       TEXT NOT NULL,
    ended_at         TEXT
);

CREATE INDEX IF NOT EXISTS idx_call_caller ON call_history(caller_id);
CREATE INDEX IF NOT EXISTS idx_call_callee ON call_history(callee_id);

-- ── 7. SCHEDULED MESSAGES TABLE ──────────────────────────────────────
CREATE TABLE IF NOT EXISTS scheduled_messages (
    id                 SERIAL PRIMARY KEY,
    sender_id          INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    receiver_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ciphertext         TEXT    NOT NULL DEFAULT '',
    nonce              TEXT    NOT NULL DEFAULT '',
    authentication_tag TEXT    NOT NULL DEFAULT '',
    tag                TEXT    NOT NULL DEFAULT '',
    encrypted_package  TEXT    NOT NULL DEFAULT '',
    message_type       VARCHAR(50) NOT NULL DEFAULT 'text',
    media_meta         TEXT    NOT NULL DEFAULT '',
    scheduled_for      TEXT    NOT NULL,
    status             VARCHAR(20) NOT NULL DEFAULT 'pending',
    created_at         TEXT    NOT NULL DEFAULT (NOW()::TEXT),
    updated_at         TEXT    NOT NULL DEFAULT (NOW()::TEXT),
    sent_at            TEXT,
    actual_message_id  INTEGER REFERENCES messages(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_sched_status_time ON scheduled_messages(status, scheduled_for);
CREATE INDEX IF NOT EXISTS idx_sched_sender ON scheduled_messages(sender_id);
CREATE INDEX IF NOT EXISTS idx_sched_receiver ON scheduled_messages(receiver_id);

-- ── 8. GROUPS TABLE ──────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS groups (
    id                 SERIAL PRIMARY KEY,
    name               VARCHAR(100) NOT NULL,
    description        TEXT NOT NULL DEFAULT '',
    avatar_url         TEXT NOT NULL DEFAULT '',
    creator_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    current_epoch      INTEGER NOT NULL DEFAULT 1,
    disappearing_timer INTEGER NOT NULL DEFAULT 0,
    created_at         TEXT NOT NULL DEFAULT (NOW()::TEXT),
    updated_at         TEXT NOT NULL DEFAULT (NOW()::TEXT)
);

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='groups' AND column_name='disappearing_timer') THEN
        ALTER TABLE groups ADD COLUMN disappearing_timer INTEGER NOT NULL DEFAULT 0;
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_groups_creator ON groups(creator_id);

-- ── 9. GROUP MEMBERS TABLE ───────────────────────────────────────────
CREATE TABLE IF NOT EXISTS group_members (
    id         SERIAL PRIMARY KEY,
    group_id   INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role       VARCHAR(20) NOT NULL DEFAULT 'member',
    joined_at  TEXT NOT NULL DEFAULT (NOW()::TEXT),
    UNIQUE(group_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_group_members_group ON group_members(group_id);
CREATE INDEX IF NOT EXISTS idx_group_members_user ON group_members(user_id);

-- ── 10. GROUP EPOCH KEYS TABLE ───────────────────────────────────────
CREATE TABLE IF NOT EXISTS group_epoch_keys (
    id            SERIAL PRIMARY KEY,
    group_id      INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    epoch         INTEGER NOT NULL,
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    creator_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    encrypted_key TEXT NOT NULL,
    created_at    TEXT NOT NULL DEFAULT (NOW()::TEXT),
    UNIQUE(group_id, epoch, user_id)
);

CREATE INDEX IF NOT EXISTS idx_group_epoch_keys_lookup ON group_epoch_keys(group_id, epoch, user_id);

-- ── 11. GROUP MESSAGES TABLE ─────────────────────────────────────────
CREATE TABLE IF NOT EXISTS group_messages (
    id                 SERIAL PRIMARY KEY,
    group_id           INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    sender_id          INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    epoch              INTEGER NOT NULL DEFAULT 1,
    ciphertext         TEXT NOT NULL DEFAULT '',
    nonce              TEXT NOT NULL DEFAULT '',
    authentication_tag TEXT NOT NULL DEFAULT '',
    tag                TEXT NOT NULL DEFAULT '',
    encrypted_package  TEXT NOT NULL DEFAULT '',
    message_type       VARCHAR(50) NOT NULL DEFAULT 'text',
    media_meta         TEXT NOT NULL DEFAULT '',
    reply_to_id        INTEGER REFERENCES group_messages(id) ON DELETE SET NULL,
    is_pinned          INTEGER NOT NULL DEFAULT 0,
    is_deleted         INTEGER NOT NULL DEFAULT 0,
    expires_at         TEXT DEFAULT NULL,
    expiration_seconds INTEGER NOT NULL DEFAULT 0,
    is_view_once       INTEGER NOT NULL DEFAULT 0,
    is_vanish          INTEGER NOT NULL DEFAULT 0,
    viewed_at          TEXT DEFAULT NULL,
    created_at         TEXT NOT NULL DEFAULT (NOW()::TEXT)
);

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='group_messages' AND column_name='expires_at') THEN
        ALTER TABLE group_messages ADD COLUMN expires_at TEXT DEFAULT NULL;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='group_messages' AND column_name='expiration_seconds') THEN
        ALTER TABLE group_messages ADD COLUMN expiration_seconds INTEGER NOT NULL DEFAULT 0;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='group_messages' AND column_name='is_view_once') THEN
        ALTER TABLE group_messages ADD COLUMN is_view_once INTEGER NOT NULL DEFAULT 0;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='group_messages' AND column_name='is_vanish') THEN
        ALTER TABLE group_messages ADD COLUMN is_vanish INTEGER NOT NULL DEFAULT 0;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='group_messages' AND column_name='viewed_at') THEN
        ALTER TABLE group_messages ADD COLUMN viewed_at TEXT DEFAULT NULL;
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_group_messages_group ON group_messages(group_id, created_at ASC);
CREATE INDEX IF NOT EXISTS idx_group_messages_expires_at ON group_messages(expires_at);

-- ── 12. GROUP MESSAGE REACTIONS TABLE ────────────────────────────────
CREATE TABLE IF NOT EXISTS group_message_reactions (
    id         SERIAL PRIMARY KEY,
    message_id INTEGER NOT NULL REFERENCES group_messages(id) ON DELETE CASCADE,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    emoji      VARCHAR(20) NOT NULL,
    created_at TEXT NOT NULL DEFAULT (NOW()::TEXT),
    UNIQUE(message_id, user_id, emoji)
);

CREATE INDEX IF NOT EXISTS idx_group_reactions_msg ON group_message_reactions(message_id);

-- ── 13. CONVERSATION SETTINGS TABLE ──────────────────────────────────
CREATE TABLE IF NOT EXISTS conversation_settings (
    id                 SERIAL PRIMARY KEY,
    user1_id           INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    user2_id           INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    disappearing_timer INTEGER NOT NULL DEFAULT 0,
    vanish_mode        INTEGER NOT NULL DEFAULT 0,
    updated_at         TEXT NOT NULL DEFAULT (NOW()::TEXT),
    UNIQUE(user1_id, user2_id)
);

CREATE INDEX IF NOT EXISTS idx_conv_settings_users ON conversation_settings(user1_id, user2_id);
