package com.example.layanalyzer.data.reference.storage

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import java.io.File

internal class ReferenceDatabase(context: Context, path: File) : SQLiteOpenHelper(context, path.absolutePath, null, 3) {
    init { setWriteAheadLoggingEnabled(true) }

    override fun onConfigure(db: SQLiteDatabase) {
        db.setForeignKeyConstraintsEnabled(true)
    }

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL("""CREATE TABLE document_artifacts (
            id INTEGER PRIMARY KEY AUTOINCREMENT, edition_id TEXT NOT NULL, artifact_sha256 TEXT NOT NULL,
            index_revision INTEGER NOT NULL, install_id TEXT NOT NULL UNIQUE, source_format TEXT NOT NULL,
            open_mode TEXT NOT NULL, body_name TEXT NOT NULL, body_bytes INTEGER NOT NULL, section_count INTEGER NOT NULL,
            UNIQUE (edition_id, artifact_sha256, index_revision)
        )""")
        db.execSQL("""CREATE TABLE document_sections (
            id INTEGER PRIMARY KEY AUTOINCREMENT, artifact_id INTEGER NOT NULL REFERENCES document_artifacts(id) ON DELETE CASCADE,
            file_key TEXT NOT NULL, section_id TEXT NOT NULL, title TEXT NOT NULL, level INTEGER NOT NULL,
            ordinal INTEGER NOT NULL, html_sha256 TEXT NOT NULL, text_sha256 TEXT NOT NULL,
            UNIQUE (artifact_id, file_key), UNIQUE (artifact_id, ordinal)
        )""")
        db.execSQL("CREATE INDEX document_sections_by_id ON document_sections(artifact_id, section_id)")
        db.execSQL("""CREATE TABLE document_locations (
            section INTEGER NOT NULL REFERENCES document_sections(id) ON DELETE CASCADE,
            kind TEXT NOT NULL, anchor TEXT, table_id TEXT, text_sha256 TEXT NOT NULL
        )""")
        db.execSQL("CREATE INDEX document_locations_by_section ON document_locations(section, kind)")
        db.execSQL("CREATE VIRTUAL TABLE document_fts USING fts4(text, tokenize=unicode61)")
        db.execSQL("""CREATE TRIGGER document_sections_delete_fts AFTER DELETE ON document_sections BEGIN
            DELETE FROM document_fts WHERE rowid = OLD.id;
        END""")
        db.execSQL("""CREATE TABLE term_aliases (
            locale TEXT NOT NULL, alias TEXT NOT NULL, term TEXT NOT NULL, PRIMARY KEY (locale, alias, term)
        )""")
        db.execSQL("""CREATE TABLE document_bookmarks (
            id INTEGER PRIMARY KEY, edition_id TEXT NOT NULL, artifact_sha256 TEXT NOT NULL,
            index_revision INTEGER NOT NULL, location_id TEXT NOT NULL, created_at INTEGER NOT NULL
        )""")
        db.execSQL("""CREATE TABLE installation_jobs (
            install_id TEXT PRIMARY KEY, edition_id TEXT NOT NULL, artifact_sha256 TEXT NOT NULL,
            index_revision INTEGER NOT NULL, state TEXT NOT NULL, updated_at INTEGER NOT NULL,
            UNIQUE (edition_id, artifact_sha256, index_revision)
        )""")
        onUpgrade(db, 1, 3)
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        if (oldVersion < 3 && newVersion >= 3) {
            db.execSQL("""CREATE TABLE clause_annotations (
                edition_id TEXT NOT NULL, artifact_sha256 TEXT NOT NULL, index_revision INTEGER NOT NULL,
                location_id TEXT NOT NULL, note TEXT NOT NULL, linked_field TEXT NOT NULL, highlighted INTEGER NOT NULL,
                PRIMARY KEY (edition_id, artifact_sha256, index_revision, location_id)
            )""")
        }
        if (oldVersion >= 2) return
        db.execSQL("ALTER TABLE document_artifacts ADD COLUMN body_present INTEGER NOT NULL DEFAULT 1")
        db.execSQL("ALTER TABLE document_artifacts ADD COLUMN sections_present INTEGER NOT NULL DEFAULT 1")
        db.execSQL("UPDATE document_artifacts SET sections_present = 0 WHERE section_count = 0")
        db.execSQL("ALTER TABLE document_artifacts ADD COLUMN descriptor TEXT")
        db.execSQL("ALTER TABLE document_bookmarks ADD COLUMN document_title TEXT")
        db.execSQL("ALTER TABLE document_bookmarks ADD COLUMN document_version TEXT")
        db.execSQL("ALTER TABLE document_bookmarks ADD COLUMN section_id TEXT")
        db.execSQL("ALTER TABLE document_bookmarks ADD COLUMN section_title TEXT")
        db.execSQL("ALTER TABLE document_bookmarks ADD COLUMN anchor TEXT")
        db.execSQL("ALTER TABLE document_bookmarks ADD COLUMN page_index INTEGER")
    }
}

internal inline fun <T> SQLiteDatabase.referenceTransaction(commitLock: Any? = null, action: () -> T): T {
    beginTransactionNonExclusive()
    try {
        val result = action()
        setTransactionSuccessful()
        return result
    } finally {
        if (commitLock == null) endTransaction()
        else synchronized(commitLock) { endTransaction() }
    }
}
