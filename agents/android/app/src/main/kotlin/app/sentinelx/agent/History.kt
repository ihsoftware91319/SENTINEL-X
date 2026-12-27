package app.sentinelx.agent

import android.content.Context
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.Index
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.Update
import java.time.Instant
import java.util.concurrent.TimeUnit
import org.json.JSONArray
import org.json.JSONObject

const val OPEN = "open"
private const val EXPECTED = "expected"
private const val RESOLVED = "resolved"

@Entity(tableName = "events", indices = [Index("fingerprint", unique = true)])
data class Event(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val fingerprint: String,
    val rule: String,
    val level: String,
    val inferred: Boolean,
    val title: String,
    val reason: String,
    val action: String,
    /** JSON list of [label, value]. */
    val facts: String,
    val app: String?,
    val firstAt: Long,
    val lastAt: Long,
    /** The owner's verdict in the dashboard. */
    val state: String = OPEN,
    val reviewedAt: Long? = null,
    /** "I know this" on the phone. It keeps the phone quiet and leaves the dashboard alone. */
    val known: Boolean = false,
    val alertedAt: Long? = null,
    /** Waits for the backend while these two differ. */
    val version: Long = 1,
    val sent: Long = 0,
) {
    val open get() = state == OPEN && !known

    fun factList(): List<Pair<String, String>> =
        JSONArray(facts).let { rows -> List(rows.length()) { rows.getJSONArray(it).run { getString(0) to getString(1) } } }

    /** What the backend is told. */
    fun report(): JSONObject = JSONObject()
        .put("fingerprint", fingerprint).put("rule", rule).put("level", level)
        .put("evidence", if (inferred) "INFERRED" else "REAL_OBSERVATION")
        .put("title", title).put("reason", reason).put("action", action)
        .put("facts", JSONArray(factList().map { JSONObject().put("label", it.first).put("value", it.second) }))
        .put("seen", JSONArray()).put("subjects", JSONArray(listOfNotNull(app?.let { "app:$it" })))
        .put("first_at", time(firstAt)).put("last_at", time(lastAt)).put("noticed_at", time(firstAt))
}

fun time(at: Long): String = Instant.ofEpochMilli(at).toString()

@Entity(tableName = "apps")
data class KnownApp(@PrimaryKey val id: String, val signers: String)

@Entity(tableName = "verdicts")
data class Verdict(@PrimaryKey val fingerprint: String, val state: String, val reviewedAt: Long)

@Entity(tableName = "meta")
data class Meta(@PrimaryKey val name: String, val value: String)

@Dao
interface Rows {
    @Query("SELECT * FROM events ORDER BY id DESC") fun events(): List<Event>
    @Query("SELECT * FROM events WHERE fingerprint = :fingerprint") fun event(fingerprint: String): Event?
    @Query("SELECT count(*) FROM events WHERE state = 'open' AND NOT known") fun openCount(): Int
    @Query("SELECT * FROM events WHERE sent != version ORDER BY id LIMIT :limit") fun waiting(limit: Int): List<Event>
    @Query("SELECT count(*) FROM events WHERE sent != version") fun waitingCount(): Int
    @Insert fun add(event: Event)
    @Update fun change(event: Event)
    @Query("UPDATE events SET sent = :version WHERE id = :id") fun confirm(id: Long, version: Long)
    @Query("UPDATE events SET known = :known WHERE id = :id") fun mark(id: Long, known: Boolean)
    @Query("UPDATE events SET alertedAt = :at WHERE id IN (:ids)") fun alerted(ids: List<Long>, at: Long)
    @Query("UPDATE events SET sent = 0") fun sendAgain()
    @Query("DELETE FROM events WHERE lastAt < :before") fun purge(before: Long)

    @Query("SELECT * FROM apps") fun apps(): List<KnownApp>
    @Insert(onConflict = OnConflictStrategy.REPLACE) fun remember(apps: List<KnownApp>)

    @Query("SELECT * FROM verdicts WHERE fingerprint = :fingerprint") fun verdict(fingerprint: String): Verdict?
    @Query("DELETE FROM verdicts") fun clearVerdicts()
    @Insert(onConflict = OnConflictStrategy.REPLACE) fun judge(verdicts: List<Verdict>)

    @Query("SELECT value FROM meta WHERE name = :name") fun meta(name: String): String?
    @Insert(onConflict = OnConflictStrategy.REPLACE) fun set(meta: Meta)
    @Query("DELETE FROM meta WHERE name = :name") fun unset(name: String)
}

@Database(entities = [Event::class, KnownApp::class, Verdict::class, Meta::class], version = 1)
abstract class Store : RoomDatabase() {
    abstract fun rows(): Rows
}

/** How the last check went, and the last long time without one. */
data class CheckInfo(val at: Long, val read: List<String>, val missing: List<String>, val gap: Pair<Long, Long>?)

/**
 * This phone's own record, kept without the backend. It doubles as the queue: an event waits here
 * until the backend confirmed it, and sending it twice changes nothing.
 *
 * Mirrors history.py of the computer agent.
 */
class History(private val store: Store) {
    private val rows = store.rows()

    /** Everything one check found, and what it now knows, are written together or not at all. */
    fun record(phone: Snapshot, now: Long, judge: (known: Map<String, Set<String>>?) -> List<Finding>) = store.runInTransaction {
        val first = rows.meta("started") == null
        val known = if (first) null else rows.apps().associate { it.id to it.signers.split(' ').toSet() }
        judge(known).distinctBy { it.fingerprint }.forEach { add(it, now) }
        phone.apps?.let { apps ->
            // Removed apps stay known. Coming back from another maker is worth noticing.
            rows.remember(apps.filter { it.signers.isNotEmpty() }.map { KnownApp(it.id, it.signers.joinToString(" ")) })
            if (first) rows.set(Meta("started", time(now)))
        }
        note(phone, now)
        rows.purge(now - RETENTION)
    }

    /** Something that was noticed between two checks. With [quiet] its owner heard of it already. */
    fun found(finding: Finding, now: Long, quiet: Boolean = false) = store.runInTransaction {
        add(finding, now)
        if (quiet) rows.event(finding.fingerprint)?.let { rows.alerted(listOf(it.id), now) }
    }

    private fun add(f: Finding, now: Long) {
        val facts = JSONArray(f.facts.map { JSONArray(listOf(it.first, it.second)) }).toString()
        val old = rows.event(f.fingerprint)
        if (old == null) {
            if (rows.openCount() >= MAX_OPEN) return
            // The owner may have judged the same thing before this history existed.
            val verdict = rows.verdict(f.fingerprint)
            val (state, reviewedAt) = after(now, verdict?.state ?: OPEN, verdict?.reviewedAt)
            rows.add(
                Event(
                    fingerprint = f.fingerprint, rule = f.rule, level = f.level.key, inferred = f.inferred, title = f.title.take(300),
                    reason = f.reason.take(1000), action = f.action, facts = facts, app = f.app, firstAt = now, lastAt = now,
                    state = state, reviewedAt = reviewedAt,
                ),
            )
            return
        }
        val (state, reviewedAt) = after(now, old.state, old.reviewedAt)
        rows.change(
            old.copy(
                level = f.level.key, inferred = f.inferred, title = f.title.take(300), reason = f.reason.take(1000), action = f.action,
                facts = facts, lastAt = maxOf(now, old.lastAt), state = state, reviewedAt = reviewedAt,
                alertedAt = if (state != old.state) null else old.alertedAt, version = old.version + 1,
            ),
        )
    }

    /** Dealt with, yet it is still there: open. "Expected" stays quiet instead. */
    private fun after(now: Long, state: String, reviewedAt: Long?): Pair<String, Long?> =
        if (state == RESOLVED && reviewedAt != null && now > reviewedAt) OPEN to null else state to reviewedAt

    private fun note(phone: Snapshot, now: Long) {
        val before = checked()
        var gap = before?.gap?.takeIf { now - it.second < GAP_SHOWN }
        if (before != null && now - before.at > GAP) gap = before.at to now
        val read = listOfNotNull(
            phone.apps?.let { if (it.size == 1) "1 added app" else "${it.size} added apps" }, phone.screenLock?.let { "screen lock" },
            phone.usbDebugging?.let { "USB debugging" }, phone.securityPatch?.let { "security patch" },
            phone.certificates?.let { "added certificates" },
        )
        val json = JSONObject().put("at", now).put("read", JSONArray(read)).put("missing", JSONArray(phone.missing))
        if (gap != null) json.put("gap", JSONArray(listOf(gap.first, gap.second)))
        rows.set(Meta("checked", json.toString()))
    }

    fun checked(): CheckInfo? = rows.meta("checked")?.let { text ->
        val json = JSONObject(text)
        fun list(name: String) = json.getJSONArray(name).let { a -> List(a.length()) { a.getString(it) } }
        CheckInfo(json.getLong("at"), list("read"), list("missing"), json.optJSONArray("gap")?.let { it.getLong(0) to it.getLong(1) })
    }

    fun events(): List<Event> = rows.events()

    fun mark(event: Event, known: Boolean) = rows.mark(event.id, known)

    /** Open, not alerted yet, and more than merely unusual or asked for. */
    fun toAlert(): List<Event> = rows.events().filter { it.open && it.alertedAt == null && (it.level != Level.UNUSUAL.key || it.rule in Rules.TELL) }

    fun alerted(events: List<Event>, now: Long) = rows.alerted(events.map { it.id }, now)

    // --- Catching up with the backend -------------------------------------------------------

    /** After enrolling again the new backend knows nothing yet, so everything waits again. */
    fun belongsTo(deviceId: String) = store.runInTransaction {
        if (rows.meta("device") == deviceId) return@runInTransaction
        rows.sendAgain()
        rows.clearVerdicts()
        rows.unset("issued")
        rows.set(Meta("device", deviceId))
    }

    fun waiting(limit: Int): List<Event> = rows.waiting(limit)

    fun waitingCount(): Int = rows.waitingCount()

    /** An event that changed after it was sent keeps waiting. */
    fun confirmed(events: List<Event>) = store.runInTransaction { events.forEach { rows.confirm(it.id, it.version) } }

    /** Take over the owner's verdicts. An older answer than the last one is ignored. */
    fun judged(issued: Long, verdicts: List<Verdict>) = store.runInTransaction {
        if (issued <= (rows.meta("issued")?.toLong() ?: 0)) return@runInTransaction
        rows.set(Meta("issued", issued.toString()))
        rows.clearVerdicts()
        val valid = verdicts.filter { it.state == EXPECTED || it.state == RESOLVED }.associateBy { it.fingerprint }
        rows.judge(valid.values.toList())
        rows.events().filter { it.sent == it.version }.forEach { e ->
            val verdict = valid[e.fingerprint]
            val state = verdict?.state ?: OPEN
            if (state != e.state || verdict?.reviewedAt != e.reviewedAt) {
                // Whoever opened it again has seen it, so no alert.
                rows.change(e.copy(state = state, reviewedAt = verdict?.reviewedAt, alertedAt = e.alertedAt ?: issued))
            }
        }
    }

    companion object {
        /** The same as in the backend. */
        private val RETENTION = TimeUnit.DAYS.toMillis(90)
        private const val MAX_OPEN = 500

        /** Checks run about every 15 minutes, so this long without one deserves a note. */
        val GAP = TimeUnit.HOURS.toMillis(2)
        private val GAP_SHOWN = TimeUnit.DAYS.toMillis(7)

        @Volatile private var shared: History? = null

        /** One for the whole app, because the screen and the background work use it at the same time. */
        fun of(context: Context): History = shared ?: synchronized(this) {
            shared ?: History(Room.databaseBuilder(context.applicationContext, Store::class.java, "history.db").build()).also { shared = it }
        }
    }
}
